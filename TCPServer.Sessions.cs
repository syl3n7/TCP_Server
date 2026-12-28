using System;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Threading;

static partial class TCPServer
{
    const int SESSION_TTL_DAYS = 7;
    static readonly ConcurrentDictionary<string, Session> sessions = new();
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
        sessions[s.Token] = s;
        return s;
    }

    static Session? GetSession(string token)
    {
        if (string.IsNullOrEmpty(token)) return null;
        if (!sessions.TryGetValue(token, out var s)) return null;
        if (s.ExpiresAt < DateTime.UtcNow) { sessions.TryRemove(token, out _); return null; }
        return s;
    }

    static void DeleteSession(string? token)
    {
        if (!string.IsNullOrEmpty(token)) sessions.TryRemove(token, out _);
    }

    static void DeleteAllSessionsForUser(string username, string? exceptToken = null)
    {
        foreach (var kv in sessions)
        {
            if (kv.Value.Username.Equals(username, StringComparison.OrdinalIgnoreCase) &&
                kv.Key != exceptToken)
            {
                sessions.TryRemove(kv.Key, out _);
            }
        }
    }

    static void StartSessionCleanup()
    {
        sessionCleanupTimer = new Timer(state =>
        {
            var now = DateTime.UtcNow;
            foreach (var kv in sessions)
                if (kv.Value.ExpiresAt < now) sessions.TryRemove(kv.Key, out _);
        }, null, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(30));
    }
}