using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net.Security;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Net.WebSockets;

static partial class TCPServer
{
    static void RunSynthTest(WebSocket adminWs, string host, int port, SynthConfig cfg)
    {
        int runId = Interlocked.Increment(ref synthRunCounter);
        string runTag = $"{DateTimeOffset.UtcNow.ToUnixTimeSeconds()}_{runId}";
        var clients = new SyntheticClient[cfg.TotalClients];
        var sw = Stopwatch.StartNew();
        var sb = new StringBuilder();

        sb.AppendLine("=== SYNTH TEST ===");
        sb.AppendLine($"run={runTag} target={host}:{port}");
        sb.AppendLine($"clients={cfg.TotalClients} phases=[{string.Join(",", cfg.PhaseRoomCounts)}] msgs_per_phase={cfg.MessagesPerPhase}");

        try
        {
            // ---------- connect all clients in parallel ----------
            var connSw = Stopwatch.StartNew();
            Parallel.For(0, cfg.TotalClients, i =>
            {
                var c = new SyntheticClient($"synth_{runTag}_{i:D3}", "synthpass");
                if (c.ConnectAndAuth(host, port)) clients[i] = c;
            });
            connSw.Stop();

            int connected = 0;
            foreach (var c in clients) if (c?.Connected == true) connected++;
            sb.AppendLine($"connect+auth: {connected}/{cfg.TotalClients} in {connSw.Elapsed.TotalSeconds:F2}s");

            Thread.Sleep(400); // let "has joined" broadcasts settle

            // ---------- run each phase ----------
            for (int phaseIdx = 0; phaseIdx < cfg.PhaseRoomCounts.Length; phaseIdx++)
            {
                int roomCount = Math.Min(cfg.PhaseRoomCounts[phaseIdx], cfg.TotalClients);
                bool isGeneral = (phaseIdx == 0 && roomCount == 1);
                int perRoom = cfg.TotalClients / roomCount;
                int remainder = cfg.TotalClients % roomCount;

                var phaseSw = Stopwatch.StartNew();
                int beforeRecv = SnapshotRecv(clients);
                int beforeSent = SnapshotSent(clients);

                if (!isGeneral)
                {
                    string[] roomNames = new string[roomCount];
                    for (int r = 0; r < roomCount; r++)
                        roomNames[r] = $"synth_p{phaseIdx}_r{r}_{runTag}";

                    // create all rooms IN PARALLEL (one client per room)
                    Parallel.For(0, roomCount, r =>
                    {
                        int creatorIdx = RoomStartIndex(r, perRoom, remainder);
                        if (creatorIdx < cfg.TotalClients && clients[creatorIdx]?.Connected == true)
                            clients[creatorIdx].Send($"/create-room {roomNames[r]}");
                    });

                    // wait until server state shows all rooms exist (poll, not sleep)
                    var deadline = DateTime.UtcNow.AddSeconds(3);
                    while (DateTime.UtcNow < deadline)
                    {
                        bool allExist = true;
                        lock (roomsLock)
                        {
                            for (int r = 0; r < roomCount; r++)
                                if (!chatRooms.ContainsKey(roomNames[r].ToLower()))
                                { allExist = false; break; }
                        }
                        if (allExist) break;
                        Thread.Sleep(20);
                    }

                    // join all clients IN PARALLEL
                    Parallel.For(0, cfg.TotalClients, i =>
                    {
                        var c = clients[i];
                        if (c?.Connected != true) return;
                        int roomIdx = RoomIndexForClient(i, perRoom, remainder, roomCount);
                        c.Send($"/join-room {roomNames[roomIdx]}");
                    });

                    // wait until every room has its expected member count
                    deadline = DateTime.UtcNow.AddSeconds(5);
                    while (DateTime.UtcNow < deadline)
                    {
                        bool allInPlace = true;
                        lock (roomsLock)
                        {
                            for (int r = 0; r < roomCount; r++)
                            {
                                if (!chatRooms.TryGetValue(roomNames[r].ToLower(), out var room))
                                { allInPlace = false; break; }
                                int expected = perRoom + (r < remainder ? 1 : 0);
                                if (room.Clients.Count != expected) { allInPlace = false; break; }
                            }
                        }
                        if (allInPlace) break;
                        Thread.Sleep(20);
                    }

                    // re-snapshot: join broadcasts don't count, but this is defensive
                    beforeRecv = SnapshotRecv(clients);
                    beforeSent = SnapshotSent(clients);
                }

                // send messages IN PARALLEL
                int msgsPerPhase = cfg.MessagesPerPhase;
                Parallel.For(0, cfg.TotalClients, i =>
                {
                    var c = clients[i];
                    if (c?.Connected != true) return;
                    for (int m = 0; m < msgsPerPhase; m++)
                    {
                        c.SendChat($"p{phaseIdx} m{m} from {c.Name}");
                        if (msgsPerPhase > 1) Thread.Sleep(20); // tiny stagger to avoid a single TCP burst
                    }
                });

                // wait until receive count stops growing (poll, not sleep)
                WaitForSettle(clients, 400, 8000);

                phaseSw.Stop();
                int actualRecv = SnapshotRecv(clients) - beforeRecv;
                int actualSent = SnapshotSent(clients) - beforeSent;

                // theoretical expected receives (incl. self-echo): sum(room_size^2) * msgs
                long expectedRecv = 0;
                if (isGeneral)
                    expectedRecv = (long)cfg.TotalClients * cfg.TotalClients * msgsPerPhase;
                else
                    for (int r = 0; r < roomCount; r++)
                    {
                        long size = perRoom + (r < remainder ? 1 : 0);
                        expectedRecv += size * size * msgsPerPhase;
                    }

                string roomDesc = isGeneral ? "general" : $"{roomCount} rooms";
                sb.AppendLine($"[P{phaseIdx + 1}] {roomDesc} x {cfg.TotalClients}  sent={actualSent}  recv={actualRecv}  exp={expectedRecv}  t={phaseSw.Elapsed.TotalSeconds:F2}s");
            }

            // ---------- summary ----------
            sw.Stop();
            int totalErr = 0, minR = int.MaxValue, maxR = 0;
            foreach (var c in clients)
            {
                if (c == null) continue;
                totalErr += c.Errors;
                int r = Volatile.Read(ref c.ReceivedCount);
                if (r < minR) minR = r;
                if (r > maxR) maxR = r;
            }
            if (minR == int.MaxValue) minR = 0;

            sb.AppendLine("---");
            sb.AppendLine($"duration={sw.Elapsed.TotalSeconds:F2}s  connected={connected}/{cfg.TotalClients}  errors={totalErr}");
            sb.AppendLine($"per_client_recv  min={minR}  max={maxR}  avg={(connected > 0 ? (double)SnapshotRecv(clients) / connected : 0):F1}");
            sb.AppendLine("=== END SYNTH TEST ===");
        }
        catch (Exception ex)
        {
            sb.AppendLine($"FATAL: {ex.Message}");
        }
        finally
        {
            foreach (var c in clients) c?.Close();
            sb.AppendLine("clients closed.");
        }

        try { SendResponse(adminWs, sb.ToString()); }
        catch { Console.WriteLine("[synth] report delivery failed"); }
    }
    static int RoomStartIndex(int roomIdx, int perRoom, int remainder)
    {
        int offset = 0;
        for (int i = 0; i < roomIdx; i++) offset += perRoom + (i < remainder ? 1 : 0);
        return offset;
    }
    static int RoomIndexForClient(int clientIdx, int perRoom, int remainder, int roomCount)
    {
        int offset = 0;
        for (int r = 0; r < roomCount; r++)
        {
            int sz = perRoom + (r < remainder ? 1 : 0);
            if (clientIdx < offset + sz) return r;
            offset += sz;
        }
        return roomCount - 1;
    }
    static void WaitForSettle(SyntheticClient[] clients, int stableMs, int maxMs)
    {
        int lastSum = SnapshotRecv(clients);
        var lastChange = DateTime.UtcNow;
        var start = DateTime.UtcNow;
        while ((DateTime.UtcNow - start).TotalMilliseconds < maxMs)
        {
            Thread.Sleep(50);
            int curSum = SnapshotRecv(clients);
            if (curSum != lastSum) { lastSum = curSum; lastChange = DateTime.UtcNow; }
            else if ((DateTime.UtcNow - lastChange).TotalMilliseconds >= stableMs) return;
        }
    }
    static int SnapshotRecv(SyntheticClient[] arr)
    {
        int sum = 0;
        foreach (var c in arr) if (c != null) sum += Volatile.Read(ref c.ReceivedCount);
        return sum;
    }
    static int SnapshotSent(SyntheticClient[] arr)
    {
        int sum = 0;
        foreach (var c in arr) if (c != null) sum += Volatile.Read(ref c.SentChatCount);
        return sum;
    }
}