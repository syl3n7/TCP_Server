using System;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Net.WebSockets;

static partial class TCPServer
{
    internal static void SendResponse(WebSocket ws, string message)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(message + "\n");
        lock (ws)
        {
            ws.SendAsync(bytes.AsMemory(), WebSocketMessageType.Text, endOfMessage: true,
                        CancellationToken.None)
            .ConfigureAwait(false).GetAwaiter().GetResult();
        }
    }
    internal static void SendJson(WebSocket ws, object obj)
    {
        SendResponse(ws, JsonSerializer.Serialize(obj, JsonOpts));
    }
    static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
    };
    static string TranslateJson(string line, out string? room)
    {
        room = null;
        if (line.Length == 0 || line[0] != '{') return "";   // reject plain text
        try
        {
            using var doc = JsonDocument.Parse(line);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return "";
            string Get(string key) =>
                root.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.String ? (v.GetString() ?? "") : "";

            switch (Get("t"))
            {
                case "login":    return $"/login {Get("user")}:{Get("pass")}";
                case "register": return $"/register {Get("user")}:{Get("pass")}";
                case "setup":    return $"/setup {Get("token")}:{Get("user")}:{Get("pass")}";
                case "resume": return $"/resume {Get("token")}";
                case "logout": return "/logout";
                case "who":    return "/who";
                case "msg":
                    string rm = Get("room");
                    if (rm.Length > 0) room = rm;
                    return Get("body");
                case "join":     return $"/join {Get("room")}";
                case "leave":    return $"/leave {Get("room")}";
                case "react":
                    {
                        if (!root.TryGetProperty("id", out var idEl) || !idEl.TryGetInt64(out long mid)) return "";
                        string emoji = Get("emoji");
                        if (emoji.Length == 0) return "";
                        return $"/react {mid}|{emoji}";
                    }
                case "dm":       return $"/dm {Get("to")} {Get("body")}";
                case "password": //brackets so that the local declarations work :-)
                    {
                        string pwOld = Convert.ToBase64String(Encoding.UTF8.GetBytes(Get("old")));
                        string pwNew = Convert.ToBase64String(Encoding.UTF8.GetBytes(Get("new")));
                        return $"/password {pwOld}|{pwNew}";
                    }
                case "history": return $"/history {Get("conv")}";
                case "typing":
                    string trm = Get("room");
                    if (trm.Length > 0) room = trm;
                    return "/typing";
                default:         return "";
            }
        }
        catch (JsonException) { return ""; }   // was: return line — now text is dead
    }
    static void LogMessage(string username, string roomName, string message)
    {
        try
        {
            string logEntry = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} | {username} | {roomName} | {message}";
            File.AppendAllText("chat_log.txt", logEntry + Environment.NewLine);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Error logging message: {ex.Message}");
        }
    }

    internal static void SendSys(WebSocket ws, string body, string? room = null)
    {
        SendJson(ws, new Evt { T = "sys", Room = room, Body = body, Ts = DateTime.UtcNow.ToString("o") });
    }

    internal static void SendOk(WebSocket ws, string what, string? extra = null)
    {
        SendJson(ws, new Evt { T = "ok", Body = extra ?? what, Ts = DateTime.UtcNow.ToString("o") });
    }

    internal static void SendErr(WebSocket ws, string body, string? room = null)
    {
        SendJson(ws, new Evt { T = "err", Room = room, Body = body });
    }

    //send timestamp to client
    internal static void SendTimestamp(WebSocket ws)
    {
        string timestamp = DateTime.UtcNow.ToString("o");
        SendJson(ws, new { t = "timestamp", value = timestamp });
    }

    //message to client that server is shutting down
    internal static void SendShutdownMessage(WebSocket ws)
    {
        SendJson(ws, new { t = "shutdown", message = "Server is shutting down. Please reconnect later." });
    }

    //send message to client that server is restarting
    internal static void SendRestartMessage(WebSocket ws)
    {
        SendJson(ws, new { t = "restart", message = "Server is restarting. Please reconnect later." });
    }

    //send message to client that server is under maintenance
    internal static void SendMaintenanceMessage(WebSocket ws)
    {
        SendJson(ws, new { t = "maintenance", message = "Server is under maintenance. Please reconnect later." });
    }
}