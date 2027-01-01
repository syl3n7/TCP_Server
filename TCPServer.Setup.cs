using System.Security.Cryptography;
using System.Text;
using MySqlConnector;

static partial class TCPServer
{
    private static readonly string setupToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
    private static readonly object setupLock = new object();

    // Fails closed: if the DB cannot answer, registration stays locked
    static bool SetupRequired()
    {
        try
        {
            using var connection = new MySqlConnection(connectionString);
            connection.Open();
            using var cmd = new MySqlCommand("SELECT COUNT(*) FROM admins", connection);
            return Convert.ToInt64(cmd.ExecuteScalar()) == 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"SetupRequired error: {ex.Message}");
            return true;
        }
    }

    static bool IsAdmin(string? username)
    {
        if (string.IsNullOrEmpty(username)) return false;
        try
        {
            using var connection = new MySqlConnection(connectionString);
            connection.Open();
            using var cmd = new MySqlCommand("SELECT COUNT(*) FROM admins WHERE username = @u", connection);
            cmd.Parameters.AddWithValue("@u", username);
            return Convert.ToInt64(cmd.ExecuteScalar()) > 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"IsAdmin error: {ex.Message}");
            return false;
        }
    }

    static bool CreateFirstAdmin(string token, string username, string password)
    {
        lock (setupLock)
        {
            if (!SetupRequired()) return false;
            if (!CryptographicOperations.FixedTimeEquals(
                    Encoding.UTF8.GetBytes(token.Trim().ToUpperInvariant()),
                    Encoding.UTF8.GetBytes(setupToken))) return false;
            if (string.IsNullOrWhiteSpace(username) || string.IsNullOrEmpty(password)) return false;
            if (!RegisterUserToDatabase(username, password)) return false;

            try
            {
                using var connection = new MySqlConnection(connectionString);
                connection.Open();
                using var cmd = new MySqlCommand("INSERT INTO admins (username) VALUES (@u)", connection);
                cmd.Parameters.AddWithValue("@u", username);
                return cmd.ExecuteNonQuery() > 0;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"CreateFirstAdmin error: {ex.Message}");
                return false;
            }
        }
    }
}
