using System;
using MySqlConnector;
using System.Security.Cryptography;
using System.Threading;

static partial class TCPServer
{
    const int SESSION_TTL_DAYS = 7;
    static Timer? sessionCleanupTimer;

    static string GenerateToken()
    {
        byte[] b = RandomNumberGenerator.GetBytes(32);
        return Convert.ToBase64String(b).Replace("+", "-").Replace("/", "_").TrimEnd('=');
    }

    static Session CreateSession(string username)
    {
        var s = new Session
        {
            Token = GenerateToken(),
            Username = username,
            CreatedAt = DateTime.UtcNow,
            ExpiresAt = DateTime.UtcNow.AddDays(SESSION_TTL_DAYS)
        };

        using var connection = new MySqlConnection(connectionString);
        connection.Open();
        string sql = @"INSERT INTO sessions (token, username, created_at, expires_at)
                       VALUES (@token, @username, @created, @expires)";
        using var cmd = new MySqlCommand(sql, connection);
        cmd.Parameters.AddWithValue("@token", s.Token);
        cmd.Parameters.AddWithValue("@username", s.Username);
        cmd.Parameters.AddWithValue("@created", s.CreatedAt);
        cmd.Parameters.AddWithValue("@expires", s.ExpiresAt);
        cmd.ExecuteNonQuery();
        return s;
    }

    static Session? GetSession(string token)
    {
        if (string.IsNullOrEmpty(token)) return null;
        try
        {
            using var connection = new MySqlConnection(connectionString);
            connection.Open();
            string sql = @"SELECT token, username, created_at, expires_at
                           FROM sessions
                           WHERE token = @token AND expires_at > UTC_TIMESTAMP()";
            using var cmd = new MySqlCommand(sql, connection);
            cmd.Parameters.AddWithValue("@token", token);
            using var reader = cmd.ExecuteReader();
            if (!reader.Read()) return null;
            return new Session
            {
                Token = reader.GetString("token"),
                Username = reader.GetString("username"),
                CreatedAt = DateTime.SpecifyKind(reader.GetDateTime("created_at"), DateTimeKind.Utc),
                ExpiresAt = DateTime.SpecifyKind(reader.GetDateTime("expires_at"), DateTimeKind.Utc)
            };
        }
        catch (Exception ex)
        {
            Console.WriteLine($"GetSession error: {ex.Message}");
            return null;
        }
    }

    static void DeleteSession(string? token)
    {
        if (string.IsNullOrEmpty(token)) return;
        try
        {
            using var connection = new MySqlConnection(connectionString);
            connection.Open();
            using var cmd = new MySqlCommand("DELETE FROM sessions WHERE token = @token", connection);
            cmd.Parameters.AddWithValue("@token", token);
            cmd.ExecuteNonQuery();
        }
        catch (Exception ex) { Console.WriteLine($"DeleteSession error: {ex.Message}"); }
    }

    static void DeleteAllSessionsForUser(string username, string? exceptToken = null)
    {
        try
        {
            using var connection = new MySqlConnection(connectionString);
            connection.Open();
            string sql = exceptToken != null
                ? "DELETE FROM sessions WHERE username = @u AND token <> @except"
                : "DELETE FROM sessions WHERE username = @u";
            using var cmd = new MySqlCommand(sql, connection);
            cmd.Parameters.AddWithValue("@u", username);
            if (exceptToken != null) cmd.Parameters.AddWithValue("@except", exceptToken);
            cmd.ExecuteNonQuery();
        }
        catch (Exception ex) { Console.WriteLine($"DeleteAllSessionsForUser error: {ex.Message}"); }
    }

    static void StartSessionCleanup()
    {
        sessionCleanupTimer = new Timer(state =>
        {
            try
            {
                using var connection = new MySqlConnection(connectionString);
                connection.Open();
                using var cmd = new MySqlCommand("DELETE FROM sessions WHERE expires_at < UTC_TIMESTAMP()", connection);
                int deleted = cmd.ExecuteNonQuery();
                if (deleted > 0) Console.WriteLine($"[sessions] cleaned up {deleted} expired");
            }
            catch (Exception ex) { Console.WriteLine($"[sessions] cleanup error: {ex.Message}"); }
        }, null, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(30));
    }
}