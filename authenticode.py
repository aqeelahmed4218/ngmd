"""Digital-signature (Authenticode) check for Windows programs.

On Windows we ask the operating system itself (WinVerifyTrust, the same API
Explorer and SmartScreen use) whether the embedded signature is valid, i.e.
the file has not been modified since it was signed and the certificate chains
to a trusted root. Revocation is NOT checked online (no network calls).

We also read the signer's name from the certificate block (needs the
'cryptography' package). On other operating systems we can only report that a
signature block is present.

Status values
  valid       signature verified by Windows
  invalid     signature present but broken: file modified after signing (tampered)
  untrusted   signature intact but the certificate isn't trusted / expired / distrusted
  unsigned    no embedded signature (note: many Windows system files are
              'catalog-signed' instead, which this check does not look up)
  present     signature block present, could not verify (not Windows)
  error       could not check
"""
import ctypes
import os
import sys

TRUST_E_NOSIGNATURE = 0x800B0100
TRUST_E_SUBJECT_FORM_UNKNOWN = 0x800B0003
TRUST_E_PROVIDER_UNKNOWN = 0x800B0001
TRUST_E_BAD_DIGEST = 0x80096010
TRUST_E_EXPLICIT_DISTRUST = 0x800B0111
CERT_E_UNTRUSTEDROOT = 0x800B0109
CERT_E_EXPIRED = 0x800B0101
CERT_E_CHAINING = 0x800B010A
CRYPT_E_SECURITY_SETTINGS = 0x80092026
TRUST_E_CERT_SIGNATURE = 0x80096004

_MESSAGES = {
    0: "Signature is valid and trusted by Windows.",
    TRUST_E_NOSIGNATURE: "The file has no embedded digital signature.",
    TRUST_E_SUBJECT_FORM_UNKNOWN: "Windows can't check signatures on this kind of file.",
    TRUST_E_BAD_DIGEST: "The file was MODIFIED after it was signed (signature no longer matches).",
    TRUST_E_CERT_SIGNATURE: "The signature itself is corrupt.",
    TRUST_E_EXPLICIT_DISTRUST: "The signing certificate has been explicitly distrusted (e.g. revoked as stolen).",
    CERT_E_UNTRUSTEDROOT: "Signed with a certificate that doesn't chain to a trusted authority (self-signed?).",
    CERT_E_EXPIRED: "The signing certificate has expired and there is no timestamp.",
    CERT_E_CHAINING: "The certificate chain could not be built.",
    CRYPT_E_SECURITY_SETTINGS: "Blocked by local security settings.",
}


def _winverifytrust(path):
    from ctypes import wintypes

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD),
                    ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]

    class WINTRUST_FILE_INFO(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pcwszFilePath", wintypes.LPCWSTR),
                    ("hFile", wintypes.HANDLE), ("pgKnownSubject", ctypes.POINTER(GUID))]

    class WINTRUST_DATA(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pPolicyCallbackData", ctypes.c_void_p),
                    ("pSIPClientData", ctypes.c_void_p), ("dwUIChoice", wintypes.DWORD),
                    ("fdwRevocationChecks", wintypes.DWORD), ("dwUnionChoice", wintypes.DWORD),
                    ("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)), ("dwStateAction", wintypes.DWORD),
                    ("hWVTStateData", wintypes.HANDLE), ("pwszURLReference", wintypes.LPCWSTR),
                    ("dwProvFlags", wintypes.DWORD), ("dwUIContext", wintypes.DWORD),
                    ("pSignatureSettings", ctypes.c_void_p)]

    action = GUID(0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
    finfo = WINTRUST_FILE_INFO(ctypes.sizeof(WINTRUST_FILE_INFO), os.path.abspath(path), None, None)
    data = WINTRUST_DATA()
    data.cbStruct = ctypes.sizeof(WINTRUST_DATA)
    data.dwUIChoice = 2                  # WTD_UI_NONE
    data.fdwRevocationChecks = 0         # WTD_REVOKE_NONE
    data.dwUnionChoice = 1               # WTD_CHOICE_FILE
    data.pFile = ctypes.pointer(finfo)
    data.dwStateAction = 1               # WTD_STATEACTION_VERIFY
    data.dwProvFlags = 0x10 | 0x1000     # REVOCATION_CHECK_NONE | CACHE_ONLY_URL_RETRIEVAL (offline)

    wvt = ctypes.windll.wintrust.WinVerifyTrust
    wvt.argtypes = [wintypes.HWND, ctypes.POINTER(GUID), ctypes.c_void_p]
    wvt.restype = ctypes.c_long
    hwnd = wintypes.HWND(-1 & 0xFFFFFFFFFFFFFFFF if ctypes.sizeof(ctypes.c_void_p) == 8 else 0xFFFFFFFF)
    rc = wvt(hwnd, ctypes.byref(action), ctypes.byref(data)) & 0xFFFFFFFF
    data.dwStateAction = 2               # WTD_STATEACTION_CLOSE
    wvt(hwnd, ctypes.byref(action), ctypes.byref(data))
    return rc


def _signer(pe):
    """Common name of the leaf certificate in the PKCS#7 signature, or None."""
    try:
        from cryptography.hazmat.primitives.serialization import pkcs7
        from cryptography.x509.oid import NameOID
        d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
        raw = pe.__data__
        length = int.from_bytes(raw[d.VirtualAddress: d.VirtualAddress + 4], "little")  # WIN_CERTIFICATE.dwLength
        blob = bytes(raw[d.VirtualAddress + 8: d.VirtualAddress + min(length, d.Size)])
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            certs = pkcs7.load_der_pkcs7_certificates(blob)
        issuers = {c.issuer.rfc4514_string() for c in certs}
        leaves = [c for c in certs if c.subject.rfc4514_string() not in issuers] or certs
        # code-signing leaf: prefer one with the code-signing EKU
        for c in leaves:
            try:
                from cryptography.x509 import ExtendedKeyUsage
                from cryptography.x509.oid import ExtendedKeyUsageOID
                eku = c.extensions.get_extension_for_class(ExtendedKeyUsage).value
                if ExtendedKeyUsageOID.CODE_SIGNING in eku:
                    leaves = [c]
                    break
            except Exception:
                continue
        cn = leaves[0].subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        return cn[0].value if cn else leaves[0].subject.rfc4514_string()
    except Exception:
        return None


def check(path, pe=None):
    """{'status', 'message', 'signer'} for a PE file."""
    has_block, signer = False, None
    close = False
    try:
        if pe is None:
            import pefile
            pe, close = pefile.PE(str(path), fast_load=True), True
        d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
        has_block = d.Size > 0 and d.VirtualAddress > 0
        if has_block:
            signer = _signer(pe)
    except Exception:
        pass
    finally:
        if close:
            pe.close()

    if sys.platform != "win32":
        return ({"status": "present", "signer": signer,
                 "message": "Has a signature block, but it can only be verified on Windows."}
                if has_block else
                {"status": "unsigned", "signer": None, "message": _MESSAGES[TRUST_E_NOSIGNATURE]})
    try:
        rc = _winverifytrust(path)
    except Exception as e:
        return {"status": "error", "signer": signer, "message": f"Could not check the signature: {e}"}

    if rc == 0:
        status = "valid"
    elif rc in (TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN, TRUST_E_PROVIDER_UNKNOWN):
        status = "invalid" if has_block else "unsigned"     # a block Windows can't read = broken
    elif rc in (TRUST_E_BAD_DIGEST, TRUST_E_CERT_SIGNATURE):
        status = "invalid"
    else:
        status = "untrusted"
    msg = _MESSAGES.get(rc, f"Windows reported code 0x{rc:08X}.")
    if status == "invalid" and rc == TRUST_E_NOSIGNATURE:
        msg = "A signature block is present but Windows can't read it (corrupted or forged)."
    return {"status": status, "signer": signer, "message": msg, "code": f"0x{rc:08X}"}
