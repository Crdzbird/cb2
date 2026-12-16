using System.Text.Json.Nodes;

namespace Cb2.Tests;

internal static class Vectors
{
    public static JsonNode Load(string name) =>
        JsonNode.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "vectors", $"{name}.json")))!;

    public static string Text(this JsonNode node, string name) => node[name]!.GetValue<string>();

    public static string? OptionalText(this JsonNode node, string name) => node[name]?.GetValue<string>();

    public static byte[] Bytes(this JsonNode node, string name) => Convert.FromHexString(node.Text(name));

    public static bool Flag(this JsonNode node, string name) => node[name]?.GetValue<bool>() ?? false;

    public static string[]? Texts(this JsonNode node, string name) =>
        node[name] is JsonArray items ? [.. items.Select(item => item!.GetValue<string>())] : null;

    public static TimeSpan Seconds(this JsonNode node, string name) =>
        TimeSpan.FromSeconds(node[name]?.GetValue<long>() ?? 0);

    public static Rules Rules(this JsonNode node) => new()
    {
        Issuer = node.OptionalText("issuer"),
        Audience = node.OptionalText("audience"),
        Subject = node.OptionalText("subject"),
        AllowAnyIssuer = !node.Flag("require-issuer"),
        AllowAnyAudience = !node.Flag("require-audience"),
        RequireExpiry = node.Flag("require-exp"),
        Now = DateTimeOffset.FromUnixTimeSeconds(node["now"]!.GetValue<long>()),
        ClockSkew = node.Seconds("clock-skew"),
        MaxTokenBytes = node["max-token-bytes"]?.GetValue<int>(),
        SeenIds = node.Texts("seen-jti"),
    };

    /// <summary>What an operation came to, by the names the vectors use.</summary>
    public static string Verdict(Action action)
    {
        try
        {
            action();
            return "ok";
        }
        catch (Cb2Exception refusal)
        {
            return refusal.CodeName;
        }
    }
}
