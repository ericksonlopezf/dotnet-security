// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.XmlDSig;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Xml;

/// <summary>
/// Implements Native AOT-compatible W3C Canonical XML 1.0, Canonical XML 1.1,
/// and Exclusive XML Canonicalization 1.0 serialization without reflection.
/// </summary>
public static class CanonicalXmlSerializer
{
    private const string XmlNamespaceUri = "http://www.w3.org/XML/1998/namespace";
    private const string XmlnsNamespaceUri = "http://www.w3.org/2000/xmlns/";
    private const int MaxDepth = 128;

    private enum CanonicalizationMode
    {
        C14n10,
        C14n11,
        ExclusiveC14n10,
    }

    /// <summary>
    /// Canonicalizes an <see cref="XmlNode"/> (document or element) to UTF-8 bytes according to the specified W3C algorithm URI.
    /// </summary>
    /// <param name="node">The XML document or element to canonicalize.</param>
    /// <param name="algorithmUri">The W3C C14N 1.0, C14N 1.1, or Exclusive C14N algorithm URI.</param>
    /// <param name="inclusiveNamespacesPrefixList">
    /// Optional Exclusive C14N inclusive namespace prefixes (<c>#default</c> maps to the empty prefix),
    /// or <see langword="null"/> when no additional inclusive prefixes are specified.
    /// </param>
    /// <param name="excludedSubtree">
    /// Optional element subtree to exclude (used for the enveloped-signature transform),
    /// or <see langword="null"/> to include all descendants.
    /// </param>
    /// <returns>The canonicalized UTF-8 byte sequence without a byte order mark (BOM).</returns>
    /// <exception cref="ArgumentNullException"><paramref name="node"/> or <paramref name="algorithmUri"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="algorithmUri"/> is empty, whitespace, or not a supported W3C canonicalization algorithm,
    /// or <paramref name="node"/> is neither an <see cref="XmlDocument"/> nor an <see cref="XmlElement"/>.
    /// </exception>
    /// <exception cref="CryptographicException">The XML element hierarchy exceeds the maximum nesting depth of 128 levels.</exception>
    public static byte[] Canonicalize(
        XmlNode node,
        string algorithmUri,
        IReadOnlySet<string>? inclusiveNamespacesPrefixList = null,
        XmlElement? excludedSubtree = null)
    {
        var canonical = CanonicalizeToString(node, algorithmUri, inclusiveNamespacesPrefixList, excludedSubtree);
        return Encoding.UTF8.GetBytes(canonical);
    }

    /// <summary>
    /// Canonicalizes an <see cref="XmlNode"/> (document or element) to its canonical XML string representation.
    /// </summary>
    /// <param name="node">The XML document or element to canonicalize.</param>
    /// <param name="algorithmUri">The W3C C14N 1.0, C14N 1.1, or Exclusive C14N algorithm URI.</param>
    /// <param name="inclusiveNamespacesPrefixList">
    /// Optional Exclusive C14N inclusive namespace prefixes (<c>#default</c> maps to the empty prefix),
    /// or <see langword="null"/> when no additional inclusive prefixes are specified.
    /// </param>
    /// <param name="excludedSubtree">
    /// Optional element subtree to exclude (used for the enveloped-signature transform),
    /// or <see langword="null"/> to include all descendants.
    /// </param>
    /// <returns>The canonicalized XML string.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="node"/> or <paramref name="algorithmUri"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="algorithmUri"/> is empty, whitespace, or not a supported W3C canonicalization algorithm,
    /// or <paramref name="node"/> is neither an <see cref="XmlDocument"/> nor an <see cref="XmlElement"/>.
    /// </exception>
    /// <exception cref="CryptographicException">The XML element hierarchy exceeds the maximum nesting depth of 128 levels.</exception>
    public static string CanonicalizeToString(
        XmlNode node,
        string algorithmUri,
        IReadOnlySet<string>? inclusiveNamespacesPrefixList = null,
        XmlElement? excludedSubtree = null)
    {
        ArgumentNullException.ThrowIfNull(node);
        ArgumentException.ThrowIfNullOrWhiteSpace(algorithmUri);

        if (!TryParseAlgorithm(algorithmUri, out var mode, out var withComments))
        {
            throw new ArgumentException($"Unsupported XML canonicalization algorithm '{algorithmUri}'.", nameof(algorithmUri));
        }

        var sb = new StringBuilder(1024);

        if (node is XmlDocument doc)
        {
            if (doc.DocumentElement is null)
            {
                return string.Empty;
            }

            bool seenRoot = false;
            var emptyRendered = new Dictionary<string, string>(StringComparer.Ordinal);
            var emptyScope = new Dictionary<string, string>(StringComparer.Ordinal);

            foreach (XmlNode child in doc.ChildNodes)
            {
                if (ReferenceEquals(child, doc.DocumentElement))
                {
                    seenRoot = true;
                    WriteElement(
                        sb,
                        doc.DocumentElement,
                        mode,
                        withComments,
                        inclusiveNamespacesPrefixList,
                        excludedSubtree,
                        emptyScope,
                        emptyRendered,
                        inheritedXmlAttributes: null,
                        depth: 0);
                }
                else if (child is XmlProcessingInstruction pi)
                {
                    if (seenRoot)
                    {
                        sb.Append('\n');
                    }

                    WriteProcessingInstruction(sb, pi);

                    if (!seenRoot)
                    {
                        sb.Append('\n');
                    }
                }
                else if (withComments && child is XmlComment comment)
                {
                    if (seenRoot)
                    {
                        sb.Append('\n');
                    }

                    WriteComment(sb, comment);

                    if (!seenRoot)
                    {
                        sb.Append('\n');
                    }
                }
            }

            return sb.ToString();
        }

        if (node is XmlElement element)
        {
            var ancestorScope = CollectAncestorNamespaces(element);
            var inheritedXmlAttrs = mode == CanonicalizationMode.ExclusiveC14n10
                ? null
                : CollectInheritedXmlAttributes(element, mode);

            var emptyRendered = new Dictionary<string, string>(StringComparer.Ordinal);
            WriteElement(
                sb,
                element,
                mode,
                withComments,
                inclusiveNamespacesPrefixList,
                excludedSubtree,
                ancestorScope,
                emptyRendered,
                inheritedXmlAttrs,
                depth: 0);

            return sb.ToString();
        }

        throw new ArgumentException($"Canonicalization requires an XmlDocument or XmlElement node, but received '{node.NodeType}'.", nameof(node));
    }

    /// <summary>
    /// Parses a whitespace-delimited Exclusive C14N <c>PrefixList</c> attribute value into a set of prefixes.
    /// Converts <c>#default</c> to the empty string (<c>""</c>).
    /// </summary>
    /// <param name="prefixList">The whitespace-delimited prefix list string.</param>
    /// <returns>A normalized set of namespace prefixes.</returns>
    public static HashSet<string> ParsePrefixList(string? prefixList)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(prefixList))
        {
            return set;
        }

        var lookup = set.GetAlternateLookup<ReadOnlySpan<char>>();
        ReadOnlySpan<char> span = prefixList.AsSpan();
        int i = 0;
        while (i < span.Length)
        {
            while (i < span.Length && char.IsWhiteSpace(span[i]))
            {
                i++;
            }

            if (i >= span.Length)
            {
                break;
            }

            int start = i;
            while (i < span.Length && !char.IsWhiteSpace(span[i]))
            {
                i++;
            }

            ReadOnlySpan<char> token = span.Slice(start, i - start);
            lookup.Add(token.SequenceEqual("#default".AsSpan()) ? ReadOnlySpan<char>.Empty : token);
        }

        return set;
    }

    internal static bool IsSupportedAlgorithm(string? algorithmUri) =>
        algorithmUri is not null && TryParseAlgorithm(algorithmUri, out _, out _);

    private static bool TryParseAlgorithm(string algorithmUri, out CanonicalizationMode mode, out bool withComments)
    {
        switch (algorithmUri)
        {
            case XmlDSigConstants.C14nTransformUrl:
                mode = CanonicalizationMode.C14n10;
                withComments = false;
                return true;
            case XmlDSigConstants.C14nWithCommentsTransformUrl:
                mode = CanonicalizationMode.C14n10;
                withComments = true;
                return true;
            case XmlDSigConstants.C14n11TransformUrl:
                mode = CanonicalizationMode.C14n11;
                withComments = false;
                return true;
            case XmlDSigConstants.C14n11WithCommentsTransformUrl:
                mode = CanonicalizationMode.C14n11;
                withComments = true;
                return true;
            case XmlDSigConstants.ExcC14nTransformUrl:
                mode = CanonicalizationMode.ExclusiveC14n10;
                withComments = false;
                return true;
            case XmlDSigConstants.ExcC14nWithCommentsTransformUrl:
                mode = CanonicalizationMode.ExclusiveC14n10;
                withComments = true;
                return true;
            default:
                mode = default;
                withComments = false;
                return false;
        }
    }

    private static void WriteElement(
        StringBuilder sb,
        XmlElement element,
        CanonicalizationMode mode,
        bool withComments,
        IReadOnlySet<string>? inclusivePrefixes,
        XmlElement? excludedSubtree,
        Dictionary<string, string> parentInScopeNamespaces,
        Dictionary<string, string> renderedAncestorNamespaces,
        List<XmlAttribute>? inheritedXmlAttributes,
        int depth)
    {
        if (depth > MaxDepth)
        {
            throw new CryptographicException($"XML structure exceeds maximum canonicalization nesting depth of {MaxDepth}.");
        }

        if (excludedSubtree is not null && ReferenceEquals(element, excludedSubtree))
        {
            return;
        }

        // 1. Compute effective in-scope namespaces for this element
        var currentInScope = new Dictionary<string, string>(parentInScopeNamespaces, StringComparer.Ordinal);
        var regularAttributes = new List<XmlAttribute>();

        foreach (XmlAttribute attr in element.Attributes)
        {
            if (IsNamespaceDeclaration(attr, out var prefix))
            {
                if (!string.Equals(prefix, "xml", StringComparison.Ordinal))
                {
                    currentInScope[prefix] = attr.Value;
                }
            }
            else
            {
                regularAttributes.Add(attr);
            }
        }

        // Also ensure element's own namespace binding (in case DOM node was constructed programmatically without explicit xmlns attr)
        var elemPrefix = element.Prefix;
        if (!string.Equals(elemPrefix, "xml", StringComparison.Ordinal))
        {
            if (!string.IsNullOrEmpty(element.NamespaceURI))
            {
                currentInScope[elemPrefix] = element.NamespaceURI;
            }
            else if (string.IsNullOrEmpty(elemPrefix) &&
                     currentInScope.TryGetValue(string.Empty, out var inheritedDefaultUri) &&
                     !string.IsNullOrEmpty(inheritedDefaultUri))
            {
                currentInScope[string.Empty] = string.Empty;
            }
        }

        // Ensure attribute namespace bindings are also in scope if created via CreateAttribute(prefix, localName, ns)
        foreach (var attr in regularAttributes)
        {
            if (!string.IsNullOrEmpty(attr.Prefix) &&
                !string.Equals(attr.Prefix, "xml", StringComparison.Ordinal) &&
                !string.IsNullOrEmpty(attr.NamespaceURI))
            {
                currentInScope[attr.Prefix] = attr.NamespaceURI;
            }
        }

        // 2. Determine which namespace declarations must be rendered on this element
        var nextRendered = new Dictionary<string, string>(renderedAncestorNamespaces, StringComparer.Ordinal);
        var namespacesToRender = new List<KeyValuePair<string, string>>();

        if (mode == CanonicalizationMode.ExclusiveC14n10)
        {
            var visiblyUtilized = new HashSet<string>(StringComparer.Ordinal)
            {
                elemPrefix
            };

            foreach (var attr in regularAttributes)
            {
                if (!string.IsNullOrEmpty(attr.Prefix) && !string.Equals(attr.Prefix, "xml", StringComparison.Ordinal))
                {
                    visiblyUtilized.Add(attr.Prefix);
                }
            }

            if (inclusivePrefixes is not null)
            {
                foreach (var incPrefix in inclusivePrefixes)
                {
                    if (currentInScope.ContainsKey(incPrefix))
                    {
                        visiblyUtilized.Add(incPrefix);
                    }
                }
            }

            foreach (var prefix in visiblyUtilized)
            {
                if (string.Equals(prefix, "xml", StringComparison.Ordinal))
                {
                    continue;
                }

                currentInScope.TryGetValue(prefix, out var uri);
                uri ??= string.Empty;

                if (string.IsNullOrEmpty(prefix))
                {
                    renderedAncestorNamespaces.TryGetValue(string.Empty, out var prevDefaultUri);
                    prevDefaultUri ??= string.Empty;

                    if (!string.Equals(uri, prevDefaultUri, StringComparison.Ordinal))
                    {
                        if (!string.IsNullOrEmpty(uri) || !string.IsNullOrEmpty(prevDefaultUri))
                        {
                            namespacesToRender.Add(new KeyValuePair<string, string>(string.Empty, uri));
                            nextRendered[string.Empty] = uri;
                        }
                    }
                }
                else if (!string.IsNullOrEmpty(uri))
                {
                    if (!renderedAncestorNamespaces.TryGetValue(prefix, out var prevUri) ||
                        !string.Equals(prevUri, uri, StringComparison.Ordinal))
                    {
                        namespacesToRender.Add(new KeyValuePair<string, string>(prefix, uri));
                        nextRendered[prefix] = uri;
                    }
                }
            }
        }
        else
        {
            // Inclusive C14N 1.0 / 1.1
            foreach (var kvp in currentInScope)
            {
                var prefix = kvp.Key;
                var uri = kvp.Value;

                if (string.Equals(prefix, "xml", StringComparison.Ordinal))
                {
                    continue;
                }

                if (string.IsNullOrEmpty(prefix))
                {
                    renderedAncestorNamespaces.TryGetValue(string.Empty, out var prevDefaultUri);
                    prevDefaultUri ??= string.Empty;

                    if (!string.Equals(uri, prevDefaultUri, StringComparison.Ordinal))
                    {
                        if (!string.IsNullOrEmpty(uri) || !string.IsNullOrEmpty(prevDefaultUri))
                        {
                            namespacesToRender.Add(new KeyValuePair<string, string>(string.Empty, uri));
                            nextRendered[string.Empty] = uri;
                        }
                    }
                }
                else if (!string.IsNullOrEmpty(uri))
                {
                    if (!renderedAncestorNamespaces.TryGetValue(prefix, out var prevUri) ||
                        !string.Equals(prevUri, uri, StringComparison.Ordinal))
                    {
                        namespacesToRender.Add(new KeyValuePair<string, string>(prefix, uri));
                        nextRendered[prefix] = uri;
                    }
                }
            }
        }

        // Sort namespace nodes: default namespace ("") first, then Ordinal by prefix
        namespacesToRender.Sort(static (a, b) => string.CompareOrdinal(a.Key, b.Key));

        // Merge inherited xml:* attributes onto the apex element (for Inclusive C14N subtree canonicalization)
        if (inheritedXmlAttributes is { Count: > 0 })
        {
            var presentLocalNames = new HashSet<string>(StringComparer.Ordinal);
            foreach (var attr in regularAttributes)
            {
                if (string.Equals(attr.NamespaceURI, XmlNamespaceUri, StringComparison.Ordinal))
                {
                    presentLocalNames.Add(attr.LocalName);
                }
            }

            foreach (var inherited in inheritedXmlAttributes)
            {
                if (!presentLocalNames.Contains(inherited.LocalName))
                {
                    regularAttributes.Add(inherited);
                }
            }
        }

        // Sort regular attributes lexicographically by (NamespaceURI, LocalName) using Ordinal comparison
        regularAttributes.Sort(static (a, b) =>
        {
            int nsCmp = string.CompareOrdinal(a.NamespaceURI, b.NamespaceURI);
            return nsCmp != 0 ? nsCmp : string.CompareOrdinal(a.LocalName, b.LocalName);
        });

        // 3. Emit start tag
        sb.Append('<').Append(element.Name);

        foreach (var ns in namespacesToRender)
        {
            if (string.IsNullOrEmpty(ns.Key))
            {
                sb.Append(" xmlns=\"");
            }
            else
            {
                sb.Append(" xmlns:").Append(ns.Key).Append("=\"");
            }

            AppendEscapedAttributeValue(sb, ns.Value);
            sb.Append('"');
        }

        foreach (var attr in regularAttributes)
        {
            sb.Append(' ').Append(attr.Name).Append("=\"");
            AppendEscapedAttributeValue(sb, attr.Value);
            sb.Append('"');
        }

        sb.Append('>');

        // 4. Emit children in document order
        foreach (XmlNode child in element.ChildNodes)
        {
            switch (child.NodeType)
            {
                case XmlNodeType.Element:
                    WriteElement(
                        sb,
                        (XmlElement)child,
                        mode,
                        withComments,
                        inclusivePrefixes,
                        excludedSubtree,
                        currentInScope,
                        nextRendered,
                        inheritedXmlAttributes: null,
                        depth: depth + 1);
                    break;
                case XmlNodeType.Text:
                case XmlNodeType.CDATA:
                case XmlNodeType.Whitespace:
                case XmlNodeType.SignificantWhitespace:
                    AppendEscapedText(sb, child.Value!);
                    break;
                case XmlNodeType.ProcessingInstruction:
                    WriteProcessingInstruction(sb, (XmlProcessingInstruction)child);
                    break;
                case XmlNodeType.Comment:
                    if (withComments)
                    {
                        WriteComment(sb, (XmlComment)child);
                    }

                    break;
            }
        }

        // 5. Emit explicit end tag (never self-closing)
        sb.Append("</").Append(element.Name).Append('>');
    }

    private static Dictionary<string, string> CollectAncestorNamespaces(XmlElement element)
    {
        var ancestors = new Stack<XmlElement>();
        XmlNode? parent = element.ParentNode;
        int depth = 0;
        while (parent is XmlElement parentElem)
        {
            if (++depth > MaxDepth)
            {
                throw new CryptographicException($"XML structure exceeds maximum canonicalization nesting depth of {MaxDepth}.");
            }

            ancestors.Push(parentElem);
            parent = parentElem.ParentNode;
        }

        var scope = new Dictionary<string, string>(StringComparer.Ordinal);
        while (ancestors.Count > 0)
        {
            var anc = ancestors.Pop();
            foreach (XmlAttribute attr in anc.Attributes)
            {
                if (IsNamespaceDeclaration(attr, out var prefix) &&
                    !string.Equals(prefix, "xml", StringComparison.Ordinal))
                {
                    scope[prefix] = attr.Value;
                }
            }
        }

        return scope;
    }

    private static List<XmlAttribute>? CollectInheritedXmlAttributes(XmlElement element, CanonicalizationMode mode)
    {
        var ancestors = new Stack<XmlElement>();
        XmlNode? parent = element.ParentNode;
        while (parent is XmlElement parentElem)
        {
            ancestors.Push(parentElem);
            parent = parentElem.ParentNode;
        }

        if (ancestors.Count == 0)
        {
            return null;
        }

        var xmlAttrs = new Dictionary<string, XmlAttribute>(StringComparer.Ordinal);
        string? resolvedXmlBase = null;

        while (ancestors.Count > 0)
        {
            var anc = ancestors.Pop();
            foreach (XmlAttribute attr in anc.Attributes)
            {
                if (!string.Equals(attr.NamespaceURI, XmlNamespaceUri, StringComparison.Ordinal))
                {
                    continue;
                }

                // In C14N 1.1, xml:id is explicitly not inherited; xml:base is resolved against ancestor xml:base.
                if (string.Equals(attr.LocalName, "id", StringComparison.Ordinal))
                {
                    continue;
                }

                if (mode == CanonicalizationMode.C14n11 && string.Equals(attr.LocalName, "base", StringComparison.Ordinal))
                {
                    resolvedXmlBase = ResolveXmlBase(resolvedXmlBase, attr.Value);
                    var combinedAttr = element.OwnerDocument!.CreateAttribute("xml", "base", XmlNamespaceUri);
                    combinedAttr.Value = resolvedXmlBase;
                    xmlAttrs["base"] = combinedAttr;
                }
                else
                {
                    xmlAttrs[attr.LocalName] = attr;
                }
            }
        }

        return xmlAttrs.Count == 0 ? null : new List<XmlAttribute>(xmlAttrs.Values);
    }

    private static string ResolveXmlBase(string? baseUri, string relativeOrAbsolute)
    {
        if (string.IsNullOrEmpty(baseUri))
        {
            return relativeOrAbsolute;
        }

        if (Uri.TryCreate(baseUri, UriKind.RelativeOrAbsolute, out var parentUri) &&
            parentUri.IsAbsoluteUri &&
            Uri.TryCreate(parentUri, relativeOrAbsolute, out var combined))
        {
            return combined.OriginalString;
        }

        return relativeOrAbsolute;
    }

    private static bool IsNamespaceDeclaration(XmlAttribute attr, out string prefix)
    {
        if (string.Equals(attr.NamespaceURI, XmlnsNamespaceUri, StringComparison.Ordinal) ||
            string.Equals(attr.Name, "xmlns", StringComparison.Ordinal) ||
            attr.Name.StartsWith("xmlns:", StringComparison.Ordinal))
        {
            prefix = string.Equals(attr.Name, "xmlns", StringComparison.Ordinal)
                ? string.Empty
                : attr.LocalName;
            return true;
        }

        prefix = string.Empty;
        return false;
    }

    private static void WriteProcessingInstruction(StringBuilder sb, XmlProcessingInstruction pi)
    {
        sb.Append("<?").Append(pi.Target);
        if (!string.IsNullOrEmpty(pi.Data))
        {
            sb.Append(' ').Append(NormalizeNewlines(pi.Data));
        }

        sb.Append("?>");
    }

    private static void WriteComment(StringBuilder sb, XmlComment comment)
    {
        sb.Append("<!--");
        sb.Append(NormalizeNewlines(comment.Data));
        sb.Append("-->");
    }

    private static string NormalizeNewlines(string value) =>
        value.Contains('\r', StringComparison.Ordinal)
            ? value.Replace("\r\n", "\n", StringComparison.Ordinal)
            : value;

    private static void AppendEscapedText(StringBuilder sb, string text)
    {
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            switch (c)
            {
                case '&':
                    sb.Append("&amp;");
                    break;
                case '<':
                    sb.Append("&lt;");
                    break;
                case '>':
                    sb.Append("&gt;");
                    break;
                case '\r':
                    if (i + 1 < text.Length && text[i + 1] == '\n')
                    {
                        sb.Append('\n');
                        i++;
                    }
                    else
                    {
                        sb.Append("&#xD;");
                    }

                    break;
                default:
                    sb.Append(c);
                    break;
            }
        }
    }

    private static void AppendEscapedAttributeValue(StringBuilder sb, string value)
    {
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            switch (c)
            {
                case '&':
                    sb.Append("&amp;");
                    break;
                case '<':
                    sb.Append("&lt;");
                    break;
                case '"':
                    sb.Append("&quot;");
                    break;
                case '\t':
                    sb.Append("&#x9;");
                    break;
                case '\n':
                    sb.Append("&#xA;");
                    break;
                case '\r':
                    if (i + 1 < value.Length && value[i + 1] == '\n')
                    {
                        sb.Append("&#xA;");
                        i++;
                    }
                    else
                    {
                        sb.Append("&#xD;");
                    }

                    break;
                default:
                    sb.Append(c);
                    break;
            }
        }
    }
}
