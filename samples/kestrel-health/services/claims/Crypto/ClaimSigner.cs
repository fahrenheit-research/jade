using System.Security.Cryptography;

namespace Kestrel.Claims.Crypto
{
    // Signs insurer claim batches (demo).
    public class ClaimSigner
    {
        private readonly RSACryptoServiceProvider _rsa = new RSACryptoServiceProvider(2048);

        public byte[] Sign(byte[] batch)
        {
            using var sha = SHA1.Create();
            return _rsa.SignHash(sha.ComputeHash(batch), "SHA1");
        }
    }
}
