namespace Cb2.Interop;

/// <summary>Durations as the C library takes them.</summary>
internal static class WholeSeconds
{
    /// <summary>The seconds of a duration; one with a fraction is refused, so that none is silently lost.</summary>
    public static long Of(TimeSpan time) =>
        time.Ticks % TimeSpan.TicksPerSecond == 0
            ? time.Ticks / TimeSpan.TicksPerSecond
            : throw new Cb2Exception(ErrorCode.Argument);
}
