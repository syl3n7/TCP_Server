using System.Collections.Generic;
using System.Net.Security;
using System.Text;

class MessageReader
{
    private const int MaxPending = 8192;
    private readonly SslStream stream;
    private readonly byte[] buf = new byte[4096];
    private readonly Decoder decoder = Encoding.UTF8.GetDecoder();
    private readonly Queue<string> ready = new Queue<string>();
    private string pending = "";

    public MessageReader(SslStream stream) { this.stream = stream; }

    public string? Next()
    {
        while (ready.Count == 0)
        {
            int n = stream.Read(buf, 0, buf.Length);
            if (n == 0) return null;

            char[] chars = new char[Encoding.UTF8.GetMaxCharCount(n)];
            int c = decoder.GetChars(buf, 0, n, chars, 0);
            string text = pending + new string(chars, 0, c);

            if (text.Contains('\n'))
            {
                string[] parts = text.Split('\n');
                for (int i = 0; i < parts.Length - 1; i++) Enqueue(parts[i]);
                pending = parts[^1];
            }
            else if (pending.Length == 0 || text.Length > MaxPending)
            {
                Enqueue(text);
                pending = "";
            }
            else { pending = text; }
        }
        return ready.Dequeue();
    }

    private void Enqueue(string line)
    {
        line = line.Replace("\r", "");
        if (line.Length > 0) ready.Enqueue(line);
    }
}