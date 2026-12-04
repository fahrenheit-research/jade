using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;

namespace Kestrel.Claims.Net
{
    public static class InsurerClient
    {
        public static SslProtocols Protocols = SslProtocols.Tls | SslProtocols.Tls11 | SslProtocols.Tls12;

        public static ECDiffieHellman SessionKey() => ECDiffieHellman.Create();
        public static ECDsa BatchSigner() => ECDsa.Create();
    }
}
