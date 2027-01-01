using System.Globalization;
using System.Text;

// Brute-force throttle (in memory, cleared on restart)
sealed class Throttle
{
    class Entry { public int Fails; public int LockedAt; public DateTime LockedUntil; public DateTime LastSeen; }

    private readonly Dictionary<string, Entry> entries = new();
    private readonly Func<DateTime> now;
    private static readonly TimeSpan BaseLock = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan MaxLock = TimeSpan.FromHours(24);
    private static readonly TimeSpan Forget = TimeSpan.FromHours(24);

    public Throttle(Func<DateTime>? clock = null) => now = clock ?? (() => DateTime.UtcNow);

    // Counts the attempt up front, so parallel connections cannot all slip past the check.
    // Returns zero if allowed, else how long to wait. Call Succeeded() when the attempt works.
    public TimeSpan Begin(string ip, string? user)
    {
        lock (entries)
        {
            var t = now();
            Prune(t);
            var perIp = Get("ip|" + ip, t);
            var perUser = user == null ? null : Get(UserKey(ip, user), t);

            var until = perIp.LockedUntil;
            if (perUser != null && perUser.LockedUntil > until) until = perUser.LockedUntil;
            if (until > t) return until - t;

            Count(perIp, t, first: 20, step: 10);
            if (perUser != null) Count(perUser, t, first: 3, step: 2);
            return TimeSpan.Zero;
        }
    }

    public void Succeeded(string ip, string? user)
    {
        lock (entries)
        {
            if (user != null) entries.Remove(UserKey(ip, user));
            if (entries.TryGetValue("ip|" + ip, out var e) && e.Fails > 0)
            {
                if (e.LockedAt == e.Fails) { e.LockedAt = 0; e.LockedUntil = default; }
                e.Fails--;
            }
        }
    }

    // 1st lock at `first` fails (15 min), then doubles every `step` more, max 24 h
    private static void Count(Entry e, DateTime t, int first, int step)
    {
        e.Fails++;
        e.LastSeen = t;
        if (e.Fails < first || (e.Fails - first) % step != 0) return;
        int level = Math.Min((e.Fails - first) / step, 10);
        var duration = BaseLock * (1 << level);
        e.LockedUntil = t + (duration > MaxLock ? MaxLock : duration);
        e.LockedAt = e.Fails;
    }

    private Entry Get(string key, DateTime t)
    {
        if (entries.TryGetValue(key, out var e) && (e.LockedUntil > t || t - e.LastSeen < Forget)) return e;
        return entries[key] = new Entry { LastSeen = t };
    }

    private void Prune(DateTime t)
    {
        if (entries.Count < 10_000) return;
        foreach (var key in entries.Where(p => p.Value.LockedUntil <= t && t - p.Value.LastSeen >= Forget)
                                   .Select(p => p.Key).ToList())
            entries.Remove(key);
    }

    // MariaDB treats "Admin", "ádmin" and "admin " as the same user, so the throttle must too
    private static string UserKey(string ip, string user)
    {
        var chars = user.Trim().ToLowerInvariant().Normalize(NormalizationForm.FormD)
            .Where(c => CharUnicodeInfo.GetUnicodeCategory(c) != UnicodeCategory.NonSpacingMark);
        return $"user|{ip}|{new string(chars.ToArray())}";
    }
}

static partial class TCPServer
{
    private static readonly Throttle authThrottle = new();

    static string ThrottleMessage(TimeSpan wait) =>
        $"Too many attempts. Try again in {Math.Ceiling(wait.TotalMinutes)} min";
}
