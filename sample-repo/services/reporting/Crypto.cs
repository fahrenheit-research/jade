using System.Security.Cryptography;
using System.Text;

namespace Northwind.Reporting
{
    public static class ReportCrypto
    {
        public static byte[] SignExport(byte[] data)
        {
            using (var rsa = new RSACryptoServiceProvider(1024))
            {
                return rsa.SignData(data, new SHA1CryptoServiceProvider());
            }
        }

        public static string Checksum(string text)
        {
            using (var sha1 = SHA1.Create())
            {
                return Encoding.UTF8.GetString(sha1.ComputeHash(Encoding.UTF8.GetBytes(text)));
            }
        }

        public static ICryptoTransform LegacyEncryptor(byte[] key, byte[] iv)
        {
            var tdes = TripleDES.Create();
            return tdes.CreateEncryptor(key, iv);
        }

        public static byte[] AgreeWithBank(ECDiffieHellmanPublicKey bankKey)
        {
            using (var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256))
            {
                return ecdh.DeriveKeyMaterial(bankKey);
            }
        }
    }
}
