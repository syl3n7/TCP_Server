using System.Text.RegularExpressions;

// Rules for NEW accounts and passwords; existing ones keep working at login
static partial class TCPServer
{
    private static readonly Regex UsernamePattern = new(@"\A[A-Za-z0-9_.-]{3,32}\z", RegexOptions.Compiled);

    static string? UsernameProblem(string user) =>
        UsernamePattern.IsMatch(user) ? null : "Username: 3-32 characters, only letters, digits, _ . -";

    static string? PasswordProblem(string pw)
    {
        if (pw.Length < 8 || pw.Length > 128) return "Password must be 8-128 characters";
        // ':' splits the login command and outer spaces get trimmed, so either would lock the user out
        if (pw.Contains(':') || pw != pw.Trim()) return "Password cannot contain ':' or start/end with a space";
        return null;
    }
}
