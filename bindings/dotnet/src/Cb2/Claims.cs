using System.Globalization;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Cb2.Interop;

namespace Cb2;

/// <summary>
/// The claims of a token: the registered ones as properties, any other by name.
/// <code>new Claims { Issuer = "https://issuer.example", Audience = "api", ["role"] = "admin" }</code>
/// The library checks them when the token is sealed or signed. Claims may be read by several threads, and changed by
/// one alone.
/// </summary>
public sealed class Claims
{
    private const string TimeRead = "yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK";
    private const string TimeWritten = "yyyy-MM-dd'T'HH:mm:ss'+00:00'";

    private static readonly JsonWriterOptions Plain = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private readonly string _json;
    private JsonObject? _fields;

    /// <summary>No claims yet.</summary>
    public Claims()
    {
        _json = "{}";
        _fields = [];
    }

    private Claims(string json)
    {
        _json = json;
    }

    /// <summary>Who issued the token (<c>iss</c>).</summary>
    public string? Issuer
    {
        get => Text("iss");
        set => SetText("iss", value);
    }

    /// <summary>Who the token is about (<c>sub</c>).</summary>
    public string? Subject
    {
        get => Text("sub");
        set => SetText("sub", value);
    }

    /// <summary>Who the token is for (<c>aud</c>).</summary>
    public string? Audience
    {
        get => Text("aud");
        set => SetText("aud", value);
    }

    /// <summary>When the token stops being valid (<c>exp</c>), in whole seconds.</summary>
    public DateTimeOffset? ExpiresAt
    {
        get => Time("exp");
        set => SetTime("exp", value);
    }

    /// <summary>When the token starts being valid (<c>nbf</c>), in whole seconds.</summary>
    public DateTimeOffset? NotBefore
    {
        get => Time("nbf");
        set => SetTime("nbf", value);
    }

    /// <summary>When the token was issued (<c>iat</c>), in whole seconds.</summary>
    public DateTimeOffset? IssuedAt
    {
        get => Time("iat");
        set => SetTime("iat", value);
    }

    /// <summary>The unique id of the token (<c>jti</c>), which replay checks see.</summary>
    public string? Id
    {
        get => Text("jti");
        set => SetText("jti", value);
    }

    /// <summary>
    /// The key the token is bound to (<c>cnf</c>): the PASERK text of the client's public key, or of the proof key in a
    /// shared-key token. That proof key is a secret.
    /// </summary>
    public string? Confirmation
    {
        get => Text("cnf");
        set => SetText("cnf", value);
    }

    /// <summary>The claims as a JSON object, to read or change in place.</summary>
    /// <exception cref="Cb2Exception">The claims came from text that is not a JSON object.</exception>
    public JsonObject Fields => Volatile.Read(ref _fields) ?? Read();

    /// <summary>A claim by name; null when there is none, and for a claim that is null.</summary>
    /// <param name="name">The name of the claim.</param>
    public JsonNode? this[string name]
    {
        get => Fields[name];
        set => Fields[name] = value;
    }

    /// <summary>Claims from JSON text. The text is read when a claim is, or when the token is made.</summary>
    /// <param name="json">A JSON object.</param>
    /// <returns>The claims.</returns>
    public static Claims FromJson(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        return new Claims(json);
    }

    /// <summary>The claims as JSON text.</summary>
    /// <returns>A JSON object.</returns>
    public string ToJson()
    {
        if (Volatile.Read(ref _fields) is null)
            return _json;
        using var utf8 = ToUtf8();
        return System.Text.Encoding.UTF8.GetString(utf8.Bytes);
    }

    internal Utf8Buffer ToUtf8()
    {
        var fields = Volatile.Read(ref _fields);
        if (fields is null)
            return new Utf8Buffer(_json);
        var utf8 = new Utf8Buffer();
        using var writer = new Utf8JsonWriter(utf8, Plain);
        fields.WriteTo(writer);
        return utf8;
    }

    private JsonObject Read()
    {
        try
        {
            var read = JsonNode.Parse(_json) as JsonObject ?? throw new Cb2Exception(ErrorCode.ClaimsMalformed);
            return Interlocked.CompareExchange(ref _fields, read, null) ?? read;
        }
        catch (JsonException e)
        {
            throw new Cb2Exception(ErrorCode.ClaimsMalformed, e);
        }
    }

    private string? Text(string name)
    {
        if (Fields[name] is not { } node)
            return null;
        return node is JsonValue value && value.TryGetValue(out string? text)
            ? text
            : throw new Cb2Exception(ErrorCode.ClaimsMalformed);
    }

    private void SetText(string name, string? value)
    {
        if (value is null)
        {
            Fields.Remove(name);
            return;
        }
        Fields[name] = value;
    }

    private DateTimeOffset? Time(string name)
    {
        if (Text(name) is not { } text)
            return null;
        return DateTimeOffset.TryParseExact(
            text, TimeRead, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var time)
            ? time
            : throw new Cb2Exception(ErrorCode.ClaimsMalformed);
    }

    private void SetTime(string name, DateTimeOffset? value) =>
        SetText(name, value?.UtcDateTime.ToString(TimeWritten, CultureInfo.InvariantCulture));
}
