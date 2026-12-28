// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Cryptography.Pkcs11.Interop;

/// <summary>
/// Defines constants and return values specified by the OASIS PKCS#11 standard (Cryptoki).
/// </summary>
public static class Pkcs11Constants
{
    /// <summary>
    /// Indicates successful execution of a PKCS#11 function (<c>CKR_OK</c>).
    /// </summary>
    public const uint CKR_OK = 0x00000000;

    /// <summary>
    /// Indicates a general or unspecified PKCS#11 error (<c>CKR_GENERAL_ERROR</c>).
    /// </summary>
    public const uint CKR_GENERAL_ERROR = 0x00000005;

    /// <summary>
    /// Indicates invalid arguments supplied to a PKCS#11 function (<c>CKR_ARGUMENTS_BAD</c>).
    /// </summary>
    public const uint CKR_ARGUMENTS_BAD = 0x00000007;

    /// <summary>
    /// Indicates that the specified mechanism is invalid or unsupported (<c>CKR_MECHANISM_INVALID</c>).
    /// </summary>
    public const uint CKR_MECHANISM_INVALID = 0x00000070;

    /// <summary>
    /// Indicates that an incompatible cryptographic operation is already active on the session (<c>CKR_OPERATION_ACTIVE</c>).
    /// </summary>
    public const uint CKR_OPERATION_ACTIVE = 0x00000090;

    /// <summary>
    /// Indicates that the user PIN was incorrect (<c>CKR_PIN_INCORRECT</c>).
    /// </summary>
    public const uint CKR_PIN_INCORRECT = 0x000000A0;

    /// <summary>
    /// Indicates that the specified session handle was invalid or closed (<c>CKR_SESSION_HANDLE_INVALID</c>).
    /// </summary>
    public const uint CKR_SESSION_HANDLE_INVALID = 0x000000B3;

    /// <summary>
    /// Indicates that the signature is invalid (<c>CKR_SIGNATURE_INVALID</c>).
    /// </summary>
    public const uint CKR_SIGNATURE_INVALID = 0x000000C0;

    /// <summary>
    /// Indicates that the user is already logged in to the token (<c>CKR_USER_ALREADY_LOGGED_IN</c>).
    /// </summary>
    public const uint CKR_USER_ALREADY_LOGGED_IN = 0x00000100;

    /// <summary>
    /// Indicates that the caller-supplied output buffer is too small (<c>CKR_BUFFER_TOO_SMALL</c>).
    /// </summary>
    public const uint CKR_BUFFER_TOO_SMALL = 0x00000150;

    /// <summary>
    /// Indicates that Cryptoki is already initialized (<c>CKR_CRYPTOKI_ALREADY_INITIALIZED</c>).
    /// </summary>
    public const uint CKR_CRYPTOKI_ALREADY_INITIALIZED = 0x00000191;

    /// <summary>
    /// Specifies that OS locking mechanisms are available for concurrency (<c>CKF_OS_LOCKING_OK</c>).
    /// </summary>
    public const uint CKF_OS_LOCKING_OK = 0x00000002;

    /// <summary>
    /// Specifies that the session is read/write (<c>CKF_RW_SESSION</c>).
    /// </summary>
    public const uint CKF_RW_SESSION = 0x00000002;

    /// <summary>
    /// Specifies that the session is a serial session (<c>CKF_SERIAL_SESSION</c>). Required for all Cryptoki applications.
    /// </summary>
    public const uint CKF_SERIAL_SESSION = 0x00000004;

    /// <summary>
    /// Specifies a read-only public session state (<c>CKS_RO_PUBLIC_SESSION</c>).
    /// </summary>
    public const uint CKS_RO_PUBLIC_SESSION = 0;

    /// <summary>
    /// Specifies a read-only user functions session state (<c>CKS_RO_USER_FUNCTIONS</c>).
    /// </summary>
    public const uint CKS_RO_USER_FUNCTIONS = 1;

    /// <summary>
    /// Specifies a read/write public session state (<c>CKS_RW_PUBLIC_SESSION</c>).
    /// </summary>
    public const uint CKS_RW_PUBLIC_SESSION = 2;

    /// <summary>
    /// Specifies a read/write user functions session state (<c>CKS_RW_USER_FUNCTIONS</c>).
    /// </summary>
    public const uint CKS_RW_USER_FUNCTIONS = 3;

    /// <summary>
    /// Specifies the Security Officer user type (<c>CKU_SO</c>).
    /// </summary>
    public const uint CKU_SO = 0;

    /// <summary>
    /// Specifies the normal application user type (<c>CKU_USER</c>).
    /// </summary>
    public const uint CKU_USER = 1;

    /// <summary>
    /// Specifies the Cryptoki object class attribute type (<c>CKA_CLASS</c>).
    /// </summary>
    public const uint CKA_CLASS = 0x00000000;

    /// <summary>
    /// Specifies the UTF-8 object label attribute type (<c>CKA_LABEL</c>).
    /// </summary>
    public const uint CKA_LABEL = 0x00000003;

    /// <summary>
    /// Specifies the object class identifier for a public key object (<c>CKO_PUBLIC_KEY</c>).
    /// </summary>
    public const uint CKO_PUBLIC_KEY = 0x00000002;

    /// <summary>
    /// Specifies the object class identifier for a private key object (<c>CKO_PRIVATE_KEY</c>).
    /// </summary>
    public const uint CKO_PRIVATE_KEY = 0x00000003;

    /// <summary>
    /// Specifies the RSA PKCS #1 v1.5 mechanism type (<c>CKM_RSA_PKCS</c>).
    /// </summary>
    public const uint CKM_RSA_PKCS = 0x00000001;

    /// <summary>
    /// Specifies the SHA-256 with RSA PKCS #1 v1.5 signature mechanism (<c>CKM_SHA256_RSA_PKCS</c>).
    /// </summary>
    public const uint CKM_SHA256_RSA_PKCS = 0x00000040;

    /// <summary>
    /// Specifies the Elliptic Curve Digital Signature Algorithm mechanism (<c>CKM_ECDSA</c>).
    /// </summary>
    public const uint CKM_ECDSA = 0x00001041;
}
