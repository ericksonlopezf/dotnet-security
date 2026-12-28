// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Saml2.Xsw;

using System;
using System.Collections.Generic;
using System.Xml;
using EricksonLopez.Result;
using EricksonLopez.Security.Abstractions.Errors;
using EricksonLopez.Security.Saml2.Abstractions;
using EricksonLopez.Security.Saml2.Models;
using Result = global::EricksonLopez.Result.Result;

/// <summary>
/// Validates XML Signature Wrapping (XSW 1..8) defenses for SAML 2.0 messages.
/// </summary>
/// <remarks>
/// Enforces strict single-assertion integrity, case-insensitive duplicate ID prevention across <c>ID</c>/<c>Id</c>/<c>id</c>,
/// XML <c>NCName</c> validation, and structural placement invariants without XPath string interpolation.
/// </remarks>
public sealed class Saml2XswValidator : ISaml2XswValidator
{
    private const string Saml2AssertionNamespace = "urn:oasis:names:tc:SAML:2.0:assertion";
    private const string Saml2ProtocolNamespace = "urn:oasis:names:tc:SAML:2.0:protocol";
    private const string XmlDSigNamespace = "http://www.w3.org/2000/09/xmldsig#";
    private const int MaxXmlNestingDepth = 64;

    /// <inheritdoc />
    public Result<XmlElement> ValidateAndExtractAssertion(XmlDocument document) =>
        ValidateAndExtractAssertionCore(document, disallowedOuterIds: null);

    internal static Result<XmlElement> ValidateAndExtractAssertionCore(
        XmlDocument document,
        ISet<string>? disallowedOuterIds,
        HashSet<string>? collectedIds = null)
    {
        ArgumentNullException.ThrowIfNull(document);
        document.XmlResolver = null;

        var root = document.DocumentElement;
        if (root is null)
        {
            return Result<XmlElement>.Failure(SecurityError.InvalidToken("SAML XML document has no root element."));
        }

        var idSet = collectedIds ?? new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int totalAssertions = 0;

        var stack = new Stack<(XmlNode Node, int Depth, bool InsideDisallowedContainer)>();
        stack.Push((root, 1, false));

        while (stack.Count > 0)
        {
            var (current, depth, insideDisallowed) = stack.Pop();
            if (depth > MaxXmlNestingDepth)
            {
                return Result<XmlElement>.Failure(SecurityError.SecurityPolicyViolation(
                    "SAML.XSW",
                    $"SAML XML document exceeds maximum permitted nesting depth of {MaxXmlNestingDepth}."));
            }

            if (current is XmlElement el)
            {
                if (!TryCollectElementIds(el, idSet, disallowedOuterIds, out var idError))
                {
                    return Result<XmlElement>.Failure(idError!);
                }

                bool isAssertionName = string.Equals(el.LocalName, "Assertion", StringComparison.Ordinal) ||
                                       string.Equals(el.LocalName, "EncryptedAssertion", StringComparison.Ordinal);

                if (isAssertionName)
                {
                    if (!string.Equals(el.NamespaceURI, Saml2AssertionNamespace, StringComparison.Ordinal))
                    {
                        return Result<XmlElement>.Failure(SecurityError.SecurityPolicyViolation(
                            "SAML.XSW",
                            $"Element '<{el.Name}>' uses invalid SAML assertion namespace '{el.NamespaceURI}'."));
                    }

                    if (insideDisallowed)
                    {
                        return Result<XmlElement>.Failure(SecurityError.SecurityPolicyViolation(
                            "SAML.XSW",
                            "SAML assertion detected inside an untrusted wrapper container (<ds:Signature>, <ds:Object>, or <samlp:Extensions>)."));
                    }

                    totalAssertions++;
                }

                bool nextInsideDisallowed = insideDisallowed ||
                    (string.Equals(el.NamespaceURI, XmlDSigNamespace, StringComparison.Ordinal) &&
                     (string.Equals(el.LocalName, "Signature", StringComparison.Ordinal) ||
                      string.Equals(el.LocalName, "Object", StringComparison.Ordinal))) ||
                    (string.Equals(el.NamespaceURI, Saml2ProtocolNamespace, StringComparison.Ordinal) &&
                     (string.Equals(el.LocalName, "Extensions", StringComparison.Ordinal) ||
                      string.Equals(el.LocalName, "StatusDetail", StringComparison.Ordinal)));

                var children = el.ChildNodes;
                for (int i = children.Count - 1; i >= 0; i--)
                {
                    var child = children[i];
                    if (child is not null)
                    {
                        stack.Push((child, depth + 1, nextInsideDisallowed));
                    }
                }
            }
        }

        if (totalAssertions == 0)
        {
            return Result<XmlElement>.Failure(SecurityError.InvalidToken("No SAML assertion found in document."));
        }

        if (totalAssertions > 1)
        {
            return Result<XmlElement>.Failure(SecurityError.SecurityPolicyViolation(
                "SAML.XSW",
                "Multiple assertions found in SAML message. Only single-assertion responses are permitted to prevent XSW attacks."));
        }

        // Locate sole Assertion (direct child of <samlp:Response> or root if <saml:Assertion>/<saml:EncryptedAssertion>)
        XmlElement? targetAssertion = null;
        if ((string.Equals(root.LocalName, "Assertion", StringComparison.Ordinal) ||
             string.Equals(root.LocalName, "EncryptedAssertion", StringComparison.Ordinal)) &&
            string.Equals(root.NamespaceURI, Saml2AssertionNamespace, StringComparison.Ordinal))
        {
            targetAssertion = root;
        }
        else if (string.Equals(root.LocalName, "Response", StringComparison.Ordinal) &&
                 string.Equals(root.NamespaceURI, Saml2ProtocolNamespace, StringComparison.Ordinal))
        {
            foreach (XmlNode child in root.ChildNodes)
            {
                if (child is XmlElement el &&
                    (string.Equals(el.LocalName, "Assertion", StringComparison.Ordinal) ||
                     string.Equals(el.LocalName, "EncryptedAssertion", StringComparison.Ordinal)) &&
                    string.Equals(el.NamespaceURI, Saml2AssertionNamespace, StringComparison.Ordinal))
                {
                    targetAssertion = el;
                }
            }
        }

        if (targetAssertion is null)
        {
            return Result<XmlElement>.Failure(SecurityError.SecurityPolicyViolation(
                "SAML.XSW",
                "Assertion element is not a direct child of Response (displaced assertion / XSW attempt detected)."));
        }

        return Result<XmlElement>.Success(targetAssertion);
    }

    internal static Result ValidateProtocolDocumentIdsAndStructure(XmlDocument document, string expectedRootLocalName)
    {
        ArgumentNullException.ThrowIfNull(document);
        document.XmlResolver = null;

        var root = document.DocumentElement;
        if (root is null)
        {
            return Result.Failure(SecurityError.InvalidToken("SAML XML document has no root element."));
        }

        if (!string.Equals(root.LocalName, expectedRootLocalName, StringComparison.Ordinal) ||
            !string.Equals(root.NamespaceURI, Saml2ProtocolNamespace, StringComparison.Ordinal))
        {
            return Result.Failure(SecurityError.InvalidToken(
                $"Expected SAML protocol root '<samlp:{expectedRootLocalName}>', got '<{root.Name}>'."));
        }

        var idSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var stack = new Stack<(XmlNode Node, int Depth, bool InsideSignatureOrExtensions)>();
        stack.Push((root, 1, false));

        while (stack.Count > 0)
        {
            var (current, depth, insideWrapper) = stack.Pop();
            if (depth > MaxXmlNestingDepth)
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "SAML.XSW",
                    $"SAML XML document exceeds maximum permitted nesting depth of {MaxXmlNestingDepth}."));
            }

            if (current is XmlElement el)
            {
                if (!TryCollectElementIds(el, idSet, disallowedOuterIds: null, out var idError))
                {
                    return Result.Failure(idError!);
                }

                if (!ReferenceEquals(el, root) &&
                    string.Equals(el.LocalName, expectedRootLocalName, StringComparison.Ordinal))
                {
                    return Result.Failure(SecurityError.SecurityPolicyViolation(
                        "SAML.XSW",
                        $"Nested or wrapped '<{el.Name}>' element detected inside SAML protocol message."));
                }

                if (insideWrapper &&
                    (string.Equals(el.NamespaceURI, Saml2ProtocolNamespace, StringComparison.Ordinal) ||
                     string.Equals(el.NamespaceURI, Saml2AssertionNamespace, StringComparison.Ordinal)))
                {
                    return Result.Failure(SecurityError.SecurityPolicyViolation(
                        "SAML.XSW",
                        $"SAML element '<{el.Name}>' is prohibited inside <ds:Signature>, <ds:Object>, or <samlp:Extensions>."));
                }

                bool nextInsideWrapper = insideWrapper ||
                    (string.Equals(el.NamespaceURI, XmlDSigNamespace, StringComparison.Ordinal) &&
                     (string.Equals(el.LocalName, "Signature", StringComparison.Ordinal) ||
                      string.Equals(el.LocalName, "Object", StringComparison.Ordinal))) ||
                    (string.Equals(el.NamespaceURI, Saml2ProtocolNamespace, StringComparison.Ordinal) &&
                     string.Equals(el.LocalName, "Extensions", StringComparison.Ordinal));

                var children = el.ChildNodes;
                for (int i = children.Count - 1; i >= 0; i--)
                {
                    var child = children[i];
                    if (child is not null)
                    {
                        stack.Push((child, depth + 1, nextInsideWrapper));
                    }
                }
            }
        }

        return Result.Success();
    }

    internal static Result ValidateGlobalUniqueIds(XmlDocument document, out XmlElement? matchedElement, string? targetId = null)
    {
        matchedElement = null;
        if (document.DocumentElement is null)
        {
            return Result.Failure(SecurityError.InvalidToken("XML document has no root element."));
        }

        var idSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var stack = new Stack<(XmlNode Node, int Depth)>();
        stack.Push((document.DocumentElement, 1));
        int matchCount = 0;

        while (stack.Count > 0)
        {
            var (current, depth) = stack.Pop();
            if (depth > MaxXmlNestingDepth)
            {
                return Result.Failure(SecurityError.SecurityPolicyViolation(
                    "SAML.XSW",
                    $"XML document exceeds maximum permitted nesting depth of {MaxXmlNestingDepth}."));
            }

            if (current is XmlElement el)
            {
                if (!TryGetSingleElementId(el, out var elemId, out var singleIdError))
                {
                    return Result.Failure(singleIdError!);
                }

                if (!string.IsNullOrEmpty(elemId))
                {
                    if (!Saml2RequestId.IsValidXmlNcName(elemId))
                    {
                        return Result.Failure(SecurityError.SecurityPolicyViolation(
                            "SAML.XSW",
                            $"Malformed XML ID '{elemId}' detected in SAML document."));
                    }

                    if (!idSet.Add(elemId))
                    {
                        return Result.Failure(SecurityError.SecurityPolicyViolation(
                            "SAML.XSW",
                            $"Duplicate ID '{elemId}' detected in XML document (XSW mitigation)."));
                    }

                    if (!string.IsNullOrEmpty(targetId) &&
                        string.Equals(elemId, targetId, StringComparison.OrdinalIgnoreCase))
                    {
                        matchCount++;
                        if (string.Equals(elemId, targetId, StringComparison.Ordinal))
                        {
                            matchedElement = el;
                        }
                    }
                }

                var children = el.ChildNodes;
                for (int i = children.Count - 1; i >= 0; i--)
                {
                    var child = children[i];
                    if (child is not null)
                    {
                        stack.Push((child, depth + 1));
                    }
                }
            }
        }

        if (!string.IsNullOrEmpty(targetId) && matchCount != 1)
        {
            matchedElement = null;
        }

        return Result.Success();
    }

    internal static bool TryGetSingleElementId(XmlElement element, out string? idValue, out Error? error)
    {
        idValue = null;
        error = null;
        int idAttributeCount = 0;

        foreach (XmlAttribute attr in element.Attributes)
        {
            if (string.Equals(attr.LocalName, "id", StringComparison.OrdinalIgnoreCase))
            {
                idAttributeCount++;
                if (idAttributeCount > 1)
                {
                    error = SecurityError.SecurityPolicyViolation(
                        "SAML.XSW",
                        $"Element '<{element.Name}>' contains multiple case-variant ID attributes (XSW attribute confusion mitigation).");
                    return false;
                }

                idValue = attr.Value;
            }
        }

        return true;
    }

    private static bool TryCollectElementIds(
        XmlElement element,
        HashSet<string> idSet,
        ISet<string>? disallowedOuterIds,
        out Error? error)
    {
        if (!TryGetSingleElementId(element, out var idVal, out error))
        {
            return false;
        }

        if (!string.IsNullOrEmpty(idVal))
        {
            if (!Saml2RequestId.IsValidXmlNcName(idVal))
            {
                error = SecurityError.SecurityPolicyViolation(
                    "SAML.XSW",
                    $"Invalid XML NCName ID '{idVal}' detected in SAML document.");
                return false;
            }

            if ((disallowedOuterIds is not null && disallowedOuterIds.Contains(idVal)) || !idSet.Add(idVal))
            {
                error = SecurityError.SecurityPolicyViolation(
                    "SAML.XSW",
                    $"Duplicate ID '{idVal}' detected in XML document (XSW mitigation).");
                return false;
            }
        }

        return true;
    }
}
