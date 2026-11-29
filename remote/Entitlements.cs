using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;
using Microsoft.Win32;
using LinkScope.Licensing;

namespace LinkScope.Remote {
    // Entitlements are never authentication or authority to perform an operation.
    // No remote operations exist in V87. Future handlers must verify afresh.
    internal sealed class EntitlementStatus {
        internal readonly string State;
        internal readonly int Features, Sessions;
        internal readonly DateTime Expires;
        internal EntitlementStatus(string state, LicenseClaims claims = null) {
            State = state;
            if (claims != null) { Features = claims.Features; Sessions = claims.Sessions; Expires = claims.Expires; }
        }
        internal string Summary() {
            return State + "; desktop-entitlement=" + ((Features & 1) != 0) + "; files-entitlement=" + ((Features & 2) != 0) + "; session-limit=" + Sessions + "; expires-utc=" + (Features == 0 ? "none" : Expires.ToString("o")) + "; read-only file exchange available only with valid license and local provisioning; network listener OFF";
        }
    }
    internal static class Entitlements {
        internal static readonly string LicensePath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "LinkScope", "settings", "remote-license.json");
        internal static EntitlementStatus Check() {
            if (string.IsNullOrEmpty(LicenseTrust.Modulus) || string.IsNullOrEmpty(LicenseTrust.Exponent)) return new EntitlementStatus("publisher-unconfigured");
            try {
                // Reject unexpected reparse points in the existing protected settings path.
                for (DirectoryInfo d = new FileInfo(LicensePath).Directory; d != null; d = d.Parent)
                    if ((d.Attributes & FileAttributes.ReparsePoint) != 0) throw new IOException();
                if ((File.GetAttributes(LicensePath) & FileAttributes.ReparsePoint) != 0) throw new IOException();
                string token;
                using (var stream = new FileStream(LicensePath, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete)) {
                    if (stream.Length < 1 || stream.Length > 8192) throw new IOException();
                    var bytes = new byte[(int)stream.Length];
                    int offset = 0;
                    while (offset < bytes.Length) { int n = stream.Read(bytes, offset, bytes.Length-offset); if (n == 0) throw new IOException(); offset += n; }
                    if (stream.ReadByte() != -1) throw new IOException();
                    token = new JavaScriptSerializer { MaxJsonLength = 8192, RecursionLimit = 4 }.Deserialize<string>(new UTF8Encoding(false, true).GetString(bytes));
                }
                string machine;
                using (var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (var key = root.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography", false)) {
                    if (key == null) throw new IOException();
                    machine = LicenseFormat.HashMachine(key.GetValue("MachineGuid") as string);
                }
                using (var rsa = LicenseFormat.NewRsa()) {
                    rsa.ImportParameters(new RSAParameters { Modulus = Convert.FromBase64String(LicenseTrust.Modulus), Exponent = Convert.FromBase64String(LicenseTrust.Exponent) });
                    return new EntitlementStatus("verified", LicenseFormat.Verify(token, rsa, machine, DateTime.UtcNow));
                }
            } catch (FileNotFoundException) { return new EntitlementStatus("license-missing"); }
              catch (DirectoryNotFoundException) { return new EntitlementStatus("license-path-missing"); }
              catch (UnauthorizedAccessException) { return new EntitlementStatus("license-access-denied"); }
              catch (CryptographicException) { return new EntitlementStatus("signature-or-trust-invalid"); }
              catch (InvalidOperationException) { return new EntitlementStatus("license-invalid-or-expired"); }
              catch (Exception) { return new EntitlementStatus("license-unverified"); }
        }
    }
}
