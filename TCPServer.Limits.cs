// Connection limits: keeps idle or hostile sockets from eating threads
static partial class TCPServer
{
    private const int MaxConnections = 200;
    private const int MaxConnectionsPerIp = 20;
    private static readonly TimeSpan AuthTimeout = TimeSpan.FromSeconds(30);

    private static int liveConnections = 0;
    private static readonly Dictionary<string, int> connectionsPerIp = new();

    static bool TryAddIpConnection(string ip)
    {
        lock (connectionsPerIp)
        {
            int n = connectionsPerIp.GetValueOrDefault(ip);
            if (n >= MaxConnectionsPerIp) return false;
            connectionsPerIp[ip] = n + 1;
            return true;
        }
    }

    static void RemoveIpConnection(string ip)
    {
        lock (connectionsPerIp)
        {
            if (connectionsPerIp.GetValueOrDefault(ip) <= 1) connectionsPerIp.Remove(ip);
            else connectionsPerIp[ip]--;
        }
    }
}
