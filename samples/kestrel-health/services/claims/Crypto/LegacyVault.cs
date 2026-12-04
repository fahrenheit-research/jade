using System.Security.Cryptography;

namespace Kestrel.Claims.Crypto
{
    // Encrypts claim attachments for the legacy insurer gateway (demo).
    public class LegacyVault
    {
        public byte[] Encrypt(byte[] key, byte[] iv, byte[] data)
        {
            using var des = TripleDES.Create();
            return des.CreateEncryptor(key, iv).TransformFinalBlock(data, 0, data.Length);
        }

        public byte[] Checksum(byte[] data)
        {
            using var md5 = MD5.Create();
            return md5.ComputeHash(data);
        }
    }
}
