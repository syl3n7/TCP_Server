class SynthConfig
{
    public int TotalClients { get; set; } = 64;
    public int[] PhaseRoomCounts { get; set; } = new[] { 1, 2, 4 };
    public int MessagesPerPhase { get; set; } = 1;
}