using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;

class SecureClientState
{
    public TcpClient Client { get; set; } = null!;
    public X509Certificate2 Certificate { get; set; } = null!;
}