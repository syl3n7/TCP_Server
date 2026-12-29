using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using MySqlConnector;

class HistoryMsg
{
    public long Id { get; set; }
    public string Sender { get; set; } = "";
    public string Body { get; set; } = "";
    public string Ts { get; set; } = "";
    public List<ReactionSummary>? Reactions { get; set; }
}

class ReactionSummary
{
    public string Emoji { get; set; } = "";
    public List<string> Users { get; set; } = new();
}

static partial class TCPServer
{
    static void SetupDatabaseConfiguration()
    {
        DbConfig config;

        // Check if config file exists
        if (File.Exists(configPath))
        {
            try
            {
                // Load existing configuration
                string jsonContent = File.ReadAllText(configPath);
                config = JsonSerializer.Deserialize<DbConfig>(jsonContent) ?? new DbConfig();
                Console.WriteLine("Database configuration loaded from file.");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error loading configuration file: {ex.Message}");
                config = GetConfigFromUser();
                SaveConfigToFile(config);
            }
        }
        else
        {
            // Configuration file doesn't exist, get from user
            Console.WriteLine("No database configuration found. Please provide MariaDB connection details:");
            config = GetConfigFromUser();
            SaveConfigToFile(config);
        }

        // Build connection string
        connectionString = $"Server={config.Server};Port={config.Port};Database={config.Database};User ID={config.Username};Password={config.Password};";

        // Test connection
        if (TestDatabaseConnection())
        {
            Console.WriteLine("Database connection successful!");
        }
        else
        {
            Console.WriteLine("Failed to connect to the database. Please check your configuration.");
            Console.WriteLine("Would you like to reconfigure? (y/n)");
            string response = Console.ReadLine()?.ToLower() ?? "";
            if (response == "y")
            {
                // Let user reconfigure without deleting file first
                config = GetConfigFromUser();
                SaveConfigToFile(config);
                // Test the new configuration
                connectionString = $"Server={config.Server};Port={config.Port};Database={config.Database};User ID={config.Username};Password={config.Password};";
                if (!TestDatabaseConnection())
                {
                    Console.WriteLine("Still unable to connect. Please check your MariaDB server.");
                    Environment.Exit(1); // Exit application
                }
            }
            else
            {
                Console.WriteLine("Cannot continue without database connection. Exiting.");
                Environment.Exit(1);
            }
        }
    }
    static DbConfig GetConfigFromUser()
    {
        DbConfig config = new DbConfig();

        Console.Write("Server address (default: localhost): ");
        string server = Console.ReadLine() ?? "";
        config.Server = string.IsNullOrWhiteSpace(server) ? "localhost" : server;

        Console.Write("Port (default: 3306): ");
        string portStr = Console.ReadLine() ?? "";
        if (!int.TryParse(portStr, out int port) && !string.IsNullOrWhiteSpace(portStr))
        {
            port = 3306;
        }
        config.Port = string.IsNullOrWhiteSpace(portStr) ? 3306 : port;

        Console.Write("Database name: ");
        config.Database = Console.ReadLine() ?? "";
        while (string.IsNullOrWhiteSpace(config.Database))
        {
            Console.Write("Database name cannot be empty. Please enter a database name: ");
            config.Database = Console.ReadLine() ?? "";
        }

        Console.Write("Username: ");
        config.Username = Console.ReadLine() ?? "";
        while (string.IsNullOrWhiteSpace(config.Username))
        {
            Console.Write("Username cannot be empty. Please enter a username: ");
            config.Username = Console.ReadLine() ?? "";
        }

        Console.Write("Password: ");
        config.Password = GetPasswordFromConsole();

        return config;
    }
    static string GetPasswordFromConsole()
    {
        string password = "";
        ConsoleKeyInfo key;

        do
        {
            key = Console.ReadKey(true);

            // Ignore any control key like Ctrl or Alt
            if (!char.IsControl(key.KeyChar))
            {
                password += key.KeyChar;
                Console.Write("*");
            }
            // Handle backspace
            else if (key.Key == ConsoleKey.Backspace && password.Length > 0)
            {
                password = password.Substring(0, password.Length - 1);
                Console.Write("\b \b");
            }
        } while (key.Key != ConsoleKey.Enter);

        Console.WriteLine();
        return password;
    }
    static void SaveConfigToFile(DbConfig config)
    {
        try
        {
            var options = new JsonSerializerOptions { WriteIndented = true };
            string jsonString = JsonSerializer.Serialize(config, options);
            File.WriteAllText(configPath, jsonString);
            Console.WriteLine($"Configuration saved to {configPath}");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Error saving configuration: {ex.Message}");
        }
    }
    static bool TestDatabaseConnection()
    {
        try
        {
            using (var connection = new MySqlConnection(connectionString))
            {
                connection.Open();
                return true;
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Connection test failed: {ex.Message}");
            return false;
        }
    }
    static void InitializeDatabase()
    {
        try
        {
            using (var connection = new MySqlConnection(connectionString))
            {
                connection.Open();

                // Create users table if it doesn't exist
                string createTableSql = @"
                    CREATE TABLE IF NOT EXISTS users (
                        id INT AUTO_INCREMENT PRIMARY KEY,
                        username VARCHAR(50) NOT NULL UNIQUE,
                        password_hash VARCHAR(64) NOT NULL,
                        salt VARCHAR(64) NOT NULL,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )";

                using (var command = new MySqlCommand(createTableSql, connection))
                {
                    command.ExecuteNonQuery();
                }

                // Create messages table if it doesn't exist
                string createMessagesSql = @"
                    CREATE TABLE IF NOT EXISTS messages (
                        id       BIGINT AUTO_INCREMENT PRIMARY KEY,
                        conv     VARCHAR(200) NOT NULL,
                        sender   VARCHAR(50)  NOT NULL,
                        body     TEXT         NOT NULL,
                        ts       DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
                        INDEX idx_conv_id (conv, id)
                    )";

                using (var command = new MySqlCommand(createMessagesSql, connection))
                {
                    command.ExecuteNonQuery();
                }

                // Create sessions table if it doesn't exist
                string createSessionsSql = @"
                    CREATE TABLE IF NOT EXISTS sessions (
                        token       VARCHAR(64)  PRIMARY KEY,
                        username    VARCHAR(50)  NOT NULL,
                        created_at  DATETIME(6)  NOT NULL,
                        expires_at  DATETIME(6)  NOT NULL,
                        INDEX idx_username (username),
                        INDEX idx_expires (expires_at)
                    )";

                using (var command = new MySqlCommand(createSessionsSql, connection))
                {
                    command.ExecuteNonQuery();
                }

                // Create reactions table if it doesn't exist
                string createReactionsSql = @"
                    CREATE TABLE IF NOT EXISTS reactions (
                        message_id  BIGINT       NOT NULL,
                        username    VARCHAR(50)  NOT NULL,
                        emoji       VARCHAR(16)  NOT NULL,
                        PRIMARY KEY (message_id, username, emoji),
                        INDEX idx_message (message_id)
                    )";

                using (var command = new MySqlCommand(createReactionsSql, connection))
                {
                    command.ExecuteNonQuery();
                }

                // Check if admin user exists, if not create it
                string checkAdminSql = "SELECT COUNT(*) FROM users WHERE username = 'admin'";
                using (var command = new MySqlCommand(checkAdminSql, connection))
                {
                    long adminCount = Convert.ToInt64(command.ExecuteScalar());
                    if (adminCount == 0)
                    {
                        // Create default admin user
                        string salt = GenerateSalt();
                        string passwordHash = HashPassword("senha123", salt);

                        string insertAdminSql = @"
                            INSERT INTO users (username, password_hash, salt)
                            VALUES (@username, @passwordHash, @salt)";

                        using (var insertCommand = new MySqlCommand(insertAdminSql, connection))
                        {
                            insertCommand.Parameters.AddWithValue("@username", "admin");
                            insertCommand.Parameters.AddWithValue("@passwordHash", passwordHash);
                            insertCommand.Parameters.AddWithValue("@salt", salt);
                            insertCommand.ExecuteNonQuery();
                        }

                        Console.WriteLine("Default admin user created");
                    }
                }

                Console.WriteLine("Database initialization completed");
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Database initialization error: {ex.Message}");
        }
    }
    static string GenerateSalt()
    {
        byte[] saltBytes = new byte[32];
        using (var rng = RandomNumberGenerator.Create())
        {
            rng.GetBytes(saltBytes);
        }
        return Convert.ToBase64String(saltBytes);
    }
    static string HashPassword(string password, string salt)
    {
        byte[] saltBytes = Convert.FromBase64String(salt);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(
            password, saltBytes,
            iterations: 600_000,
            HashAlgorithmName.SHA256,
            outputLength: 32);
        return Convert.ToBase64String(hash);
    }
    static bool ValidateUserFromDatabase(string username, string password)
    {
        try
        {
            using (var connection = new MySqlConnection(connectionString))
            {
                connection.Open();
                string sql = "SELECT password_hash, salt FROM users WHERE username = @username";

                using (var command = new MySqlCommand(sql, connection))
                {
                    command.Parameters.AddWithValue("@username", username);

                    using (var reader = command.ExecuteReader())
                    {
                        if (reader.Read())
                        {
                            string storedHash = reader.GetString("password_hash");
                            string salt = reader.GetString("salt");
                            string computedHash = HashPassword(password, salt);

                            return CryptographicOperations.FixedTimeEquals(
                                Encoding.UTF8.GetBytes(storedHash),
                                Encoding.UTF8.GetBytes(computedHash));
                        }
                    }
                }
            }
            return false;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Database error in ValidateUserFromDatabase: {ex.Message}");
            return false;
        }
    }
    static bool RegisterUserToDatabase(string username, string password)
    {
        if (username.Equals("server", StringComparison.OrdinalIgnoreCase)) return false;
        try
        {
            using (var connection = new MySqlConnection(connectionString))
            {
                connection.Open();

                // Check if username already exists
                string checkSql = "SELECT COUNT(*) FROM users WHERE username = @username";
                using (var checkCommand = new MySqlCommand(checkSql, connection))
                {
                    checkCommand.Parameters.AddWithValue("@username", username);
                    long userCount = Convert.ToInt64(checkCommand.ExecuteScalar());
                    if (userCount > 0)
                    {
                        return false;
                    }
                }

                // Username doesn't exist, create new user
                string salt = GenerateSalt();
                string passwordHash = HashPassword(password, salt);

                string insertSql = @"
                    INSERT INTO users (username, password_hash, salt)
                    VALUES (@username, @passwordHash, @salt)";

                using (var command = new MySqlCommand(insertSql, connection))
                {
                    command.Parameters.AddWithValue("@username", username);
                    command.Parameters.AddWithValue("@passwordHash", passwordHash);
                    command.Parameters.AddWithValue("@salt", salt);

                    int rowsAffected = command.ExecuteNonQuery();
                    return rowsAffected > 0;
                }
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Database error in RegisterUserToDatabase: {ex.Message}");
            return false;
        }
    }
    internal static long? SaveMessage(string conv, string sender, string body)
    {
        try
        {
            using var connection = new MySqlConnection(connectionString);
            connection.Open();
            string sql = @"INSERT INTO messages (conv, sender, body, ts)
                       VALUES (@conv, @sender, @body, @ts);
                       SELECT LAST_INSERT_ID();";
            using var cmd = new MySqlCommand(sql, connection);
            cmd.Parameters.AddWithValue("@conv", conv);
            cmd.Parameters.AddWithValue("@sender", sender);
            cmd.Parameters.AddWithValue("@body", body);
            cmd.Parameters.AddWithValue("@ts", DateTime.UtcNow);
            var result = cmd.ExecuteScalar();
            return result == null ? null : Convert.ToInt64(result);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"SaveMessage error: {ex.Message}");
            return null;
        }
    }

    static List<HistoryMsg> LoadMessages(string conv, int limit)
    {
        var result = new List<HistoryMsg>();
        try
        {
            using var connection = new MySqlConnection(connectionString);
            connection.Open();
            string sql = @"SELECT id, sender, body, ts FROM messages
                       WHERE conv = @conv ORDER BY id DESC LIMIT @limit";
            using var cmd = new MySqlCommand(sql, connection);
            cmd.Parameters.AddWithValue("@conv", conv);
            cmd.Parameters.AddWithValue("@limit", limit);
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                var dt = reader.GetDateTime("ts");
                string iso = DateTime.SpecifyKind(dt, DateTimeKind.Utc).ToString("o");
                result.Add(new HistoryMsg
                {
                    Id = reader.GetInt64("id"),
                    Sender = reader.GetString("sender"),
                    Body = reader.GetString("body"),
                    Ts = iso
                });
            }
        }
        catch (Exception ex) { Console.WriteLine($"LoadMessages error: {ex.Message}"); }

        result.Reverse();

        if (result.Count > 0)
        {
            var reactions = LoadReactions(result.Select(m => m.Id));
            foreach (var m in result)
            {
                if (reactions.TryGetValue(m.Id, out var list))
                {
                    m.Reactions = list
                        .GroupBy(r => r.emoji)
                        .Select(g => new ReactionSummary
                        {
                            Emoji = g.Key,
                            Users = g.Select(x => x.username).ToList()
                        })
                        .ToList();
                }
            }
        }
        return result;
    }

    static bool UpdatePassword(string username, string oldPassword, string newPassword)
    {
        try
        {
            if (!ValidateUserFromDatabase(username, oldPassword)) return false;

            using var connection = new MySqlConnection(connectionString);
            connection.Open();
            string newSalt = GenerateSalt();
            string newHash = HashPassword(newPassword, newSalt);
            string sql = @"UPDATE users SET password_hash = @hash, salt = @salt
                       WHERE username = @username";
            using var cmd = new MySqlCommand(sql, connection);
            cmd.Parameters.AddWithValue("@hash", newHash);
            cmd.Parameters.AddWithValue("@salt", newSalt);
            cmd.Parameters.AddWithValue("@username", username);
            return cmd.ExecuteNonQuery() > 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"UpdatePassword error: {ex.Message}");
            return false;
        }
    }

    static bool? ToggleReaction(long messageId, string username, string emoji)
    {
        try
        {
            using var conn = new MySqlConnection(connectionString);
            conn.Open();
            using (var check = new MySqlCommand(
                "SELECT COUNT(*) FROM reactions WHERE message_id=@m AND username=@u AND emoji=@e", conn))
            {
                check.Parameters.AddWithValue("@m", messageId);
                check.Parameters.AddWithValue("@u", username);
                check.Parameters.AddWithValue("@e", emoji);
                bool exists = Convert.ToInt64(check.ExecuteScalar()) > 0;
                if (exists)
                {
                    using var del = new MySqlCommand(
                        "DELETE FROM reactions WHERE message_id=@m AND username=@u AND emoji=@e", conn);
                    del.Parameters.AddWithValue("@m", messageId);
                    del.Parameters.AddWithValue("@u", username);
                    del.Parameters.AddWithValue("@e", emoji);
                    del.ExecuteNonQuery();
                    return false;
                }
            }
            using (var ins = new MySqlCommand(
                "INSERT INTO reactions (message_id, username, emoji) VALUES (@m, @u, @e)", conn))
            {
                ins.Parameters.AddWithValue("@m", messageId);
                ins.Parameters.AddWithValue("@u", username);
                ins.Parameters.AddWithValue("@e", emoji);
                ins.ExecuteNonQuery();
            }
            return true;
        }
        catch (Exception ex) { Console.WriteLine($"ToggleReaction error: {ex.Message}"); return null; }
    }

    static Dictionary<long, List<(string emoji, string username)>> LoadReactions(IEnumerable<long> messageIds)
    {
        var result = new Dictionary<long, List<(string, string)>>();
        var ids = messageIds.ToList();
        if (ids.Count == 0) return result;
        try
        {
            using var conn = new MySqlConnection(connectionString);
            conn.Open();
            var pars = new List<string>();
            for (int i = 0; i < ids.Count; i++) pars.Add($"@id{i}");
            string sql = $"SELECT message_id, emoji, username FROM reactions WHERE message_id IN ({string.Join(",", pars)})";
            using var cmd = new MySqlCommand(sql, conn);
            for (int i = 0; i < ids.Count; i++) cmd.Parameters.AddWithValue($"@id{i}", ids[i]);
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                long mid = reader.GetInt64("message_id");
                if (!result.ContainsKey(mid)) result[mid] = new List<(string, string)>();
                result[mid].Add((reader.GetString("emoji"), reader.GetString("username")));
            }
        }
        catch (Exception ex) { Console.WriteLine($"LoadReactions error: {ex.Message}"); }
        return result;
    }

    static string? GetMessageConv(long messageId)
    {
        try
        {
            using var conn = new MySqlConnection(connectionString);
            conn.Open();
            using var cmd = new MySqlCommand("SELECT conv FROM messages WHERE id=@id", conn);
            cmd.Parameters.AddWithValue("@id", messageId);
            return cmd.ExecuteScalar() as string;
        }
        catch (Exception ex) { Console.WriteLine($"GetMessageConv error: {ex.Message}"); return null; }
    }
}