using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

static partial class TCPServer
{
    private static List<TcpClient> clients = new List<TcpClient>();
    private static readonly object clientLock = new object();
    private static string connectionString = "";
    private static readonly string configPath = "db_config.json";
    private static Dictionary<string, ChatRoom> chatRooms = new Dictionary<string, ChatRoom>();
    private static readonly object roomsLock = new object();
    private static Dictionary<string, DateTime> bannedUsers = new Dictionary<string, DateTime>();
    private static readonly object synthTestLock = new object();
    private static bool synthTestRunning = false;
    private static int synthRunCounter = 0;

    internal static void Run(string[] args)
    {
        // Setup database connection
        SetupDatabaseConfiguration();

        // Initialize database and create tables if they don't exist
        InitializeDatabase();

        if (SetupRequired())
            Console.WriteLine($"SETUP REQUIRED - registration locked. Setup token: {setupToken}");

        //session cleanup 
        StartSessionCleanup();

        // Initialize the general chat room
        lock (roomsLock)
        {
            chatRooms["general"] = new ChatRoom("general");
            Console.WriteLine("Default 'general' room created");
        }

        // Load or create certificate
        X509Certificate2 serverCertificate = GetServerCertificate();

        int port = int.TryParse(Environment.GetEnvironmentVariable("TCP_PORT"), out int envPort) ? envPort : 8443;
        TcpListener server = new TcpListener(IPAddress.Any, port);
        server.Start();
        Console.WriteLine($"Secure server started on port {port}\nWaiting for connections...");

        while (true)
        {
            TcpClient client = server.AcceptTcpClient();
            
            // Loopback (synth test, health check) is exempt from the limits
            bool local = client.Client.RemoteEndPoint is IPEndPoint remote && IPAddress.IsLoopback(remote.Address);
            if (!local && Volatile.Read(ref liveConnections) >= MaxConnections)
            {
                client.Close();
                continue;
            }
            if (!local) Interlocked.Increment(ref liveConnections);

            var clientState = new SecureClientState { Client = client, Certificate = serverCertificate };
            Thread clientThread = new Thread(() =>
            {
                try { HandleSecureClient(clientState); }
                finally { if (!local) Interlocked.Decrement(ref liveConnections); }
            });
            clientThread.Start();
        }
    }

    // Method to get or create a server certificate
    static X509Certificate2 GetServerCertificate()
    {
        const string certificatePath = "server_certificate.pfx";
        string certificatePassword = Environment.GetEnvironmentVariable("CERT_PASSWORD") ?? "securepassword";

        if (File.Exists(certificatePath))
        {
            try
            {
                return X509CertificateLoader.LoadPkcs12FromFile(certificatePath, certificatePassword);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error loading existing certificate: {ex.Message}");
                // Fall through to create a new one
            }
        }

        Console.WriteLine("Creating new self-signed certificate...");

        using (var rsa = RSA.Create(2048))
        {
            var request = new CertificateRequest(
                "CN=ChatServer", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            var certificate = request.CreateSelfSigned(
                DateTimeOffset.Now,
                DateTimeOffset.Now.AddYears(1));

            File.WriteAllBytes(certificatePath,
                certificate.Export(X509ContentType.Pfx, certificatePassword));

            Console.WriteLine($"New self-signed certificate created at {certificatePath}");
            return certificate;
        }
    }
}