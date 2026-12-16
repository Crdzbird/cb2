using System.Text.Json;
using Cb2.Interop;

namespace Cb2;

/// <summary>
/// What a token must satisfy to be accepted. An issuer and an audience are required, or the rules must say that any is
/// accepted; everything else has a default. Rules do not change, so one value can serve every thread, and
/// <c>rules with { Proof = proof, Request = request }</c> adds what belongs to one request.
/// </summary>
public sealed record Rules
{
    /// <summary>The issuer the token must name.</summary>
    public string? Issuer { get; init; }

    /// <summary>The audience the token must name.</summary>
    public string? Audience { get; init; }

    /// <summary>The subject the token must name; unset, any is accepted.</summary>
    public string? Subject { get; init; }

    /// <summary>Accepts a token from any issuer.</summary>
    public bool AllowAnyIssuer { get; init; }

    /// <summary>Accepts a token for any audience.</summary>
    public bool AllowAnyAudience { get; init; }

    /// <summary>The time to check the token at; unset, the clock of this computer.</summary>
    public DateTimeOffset? Now { get; init; }

    /// <summary>
    /// How far the clocks of the issuer and this computer may differ, in whole seconds; none by default.
    /// </summary>
    public TimeSpan ClockSkew { get; init; }

    /// <summary>Whether a token must expire; true by default.</summary>
    public bool RequireExpiry { get; init; } = true;

    /// <summary>How far ahead a token may expire, in whole seconds; unset, any time.</summary>
    public TimeSpan? MaxLifetime { get; init; }

    /// <summary>The longest token accepted, in bytes; 16384 when unset.</summary>
    public int? MaxTokenBytes { get; init; }

    /// <summary>Decides on the id of the token; a token without an id is then refused.</summary>
    public ReplayCheck? Replay { get; init; }

    /// <summary>
    /// Token ids to refuse. Set, it runs instead of <see cref="Replay"/>; for tests and simple stores.
    /// </summary>
    public IReadOnlyCollection<string>? SeenIds { get; init; }

    /// <summary>Refuses a token that is not bound to a holder.</summary>
    public bool RequireConfirmation { get; init; }

    /// <summary>Accepts a token bound to a holder without a proof from that holder.</summary>
    public bool IgnoreConfirmation { get; init; }

    /// <summary>The holder proof that came with the request.</summary>
    public string? Proof { get; init; }

    /// <summary>The request that came in, which the proof must be for.</summary>
    public HolderRequest? Request { get; init; }

    /// <summary>How long a proof is fresh, in whole seconds; one minute when unset.</summary>
    public TimeSpan? ProofLifetime { get; init; }

    /// <summary>Decides on the id of the proof. A proof is refused when no check decides on it.</summary>
    public ReplayCheck? ProofReplay { get; init; }

    /// <summary>Proof ids to refuse. Set, it runs instead of <see cref="ProofReplay"/>.</summary>
    public IReadOnlyCollection<string>? SeenProofIds { get; init; }

    /// <summary>The name of the type alone, so that a proof does not end up in a log.</summary>
    /// <returns>The name of the type.</returns>
    public override string ToString() => nameof(Rules);

    internal Utf8Buffer ToUtf8()
    {
        var utf8 = new Utf8Buffer();
        try
        {
            using var json = new Utf8JsonWriter(utf8);
            json.WriteStartObject();
            WriteClaims(json);
            WriteReplay(json);
            WriteProof(json);
            json.WriteEndObject();
        }
        catch
        {
            utf8.Dispose();
            throw;
        }
        return utf8;
    }

    private void WriteClaims(Utf8JsonWriter json)
    {
        WriteText(json, "issuer"u8, Issuer);
        WriteText(json, "audience"u8, Audience);
        WriteText(json, "subject"u8, Subject);
        json.WriteBoolean("allow_any_issuer"u8, AllowAnyIssuer);
        json.WriteBoolean("allow_any_audience"u8, AllowAnyAudience);
        json.WriteBoolean("require_exp"u8, RequireExpiry);
        if (Now is { } now)
            json.WriteNumber("now"u8, now.ToUnixTimeSeconds());
        WriteSeconds(json, "clock_skew"u8, ClockSkew);
        WriteSeconds(json, "max_lifetime"u8, MaxLifetime);
        if (MaxTokenBytes is { } limit)
            json.WriteNumber("max_token_bytes"u8, limit);
    }

    private void WriteReplay(Utf8JsonWriter json)
    {
        if (Replay is not null)
            json.WriteBoolean("replay"u8, true);
        WriteIds(json, "seen_jti"u8, SeenIds);
        WriteIds(json, "proof_seen_jti"u8, SeenProofIds);
    }

    private void WriteProof(Utf8JsonWriter json)
    {
        json.WriteBoolean("require_cnf"u8, RequireConfirmation);
        json.WriteBoolean("ignore_cnf"u8, IgnoreConfirmation);
        WriteText(json, "proof"u8, Proof);
        WriteSeconds(json, "proof_lifetime"u8, ProofLifetime);
        if (Request is null)
            return;
        json.WriteStartObject("request"u8);
        WriteText(json, "htm"u8, Request.Method);
        WriteText(json, "htu"u8, Request.Target);
        WriteText(json, "nonce"u8, Request.Nonce);
        json.WriteEndObject();
    }

    private static void WriteText(Utf8JsonWriter json, ReadOnlySpan<byte> name, string? value)
    {
        if (value is not null)
            json.WriteString(name, value);
    }

    private static void WriteSeconds(Utf8JsonWriter json, ReadOnlySpan<byte> name, TimeSpan? value)
    {
        if (value is { } time)
            json.WriteNumber(name, WholeSeconds.Of(time));
    }

    private static void WriteIds(Utf8JsonWriter json, ReadOnlySpan<byte> name, IReadOnlyCollection<string>? ids)
    {
        if (ids is null)
            return;
        json.WriteStartArray(name);
        foreach (var id in ids)
            json.WriteStringValue(id);
        json.WriteEndArray();
    }
}
