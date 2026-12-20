using System.Text.Json;
using System.Text.Json.Nodes;

namespace Cb2.OAuth;

/// <summary>The few questions asked of JSON members.</summary>
internal static class Json
{
    internal static JsonObject Parse(string text) =>
        JsonNode.Parse(text) as JsonObject ?? throw new JsonException("Not a JSON object.");

    internal static string? Text(this JsonObject from, string name) =>
        from[name] is JsonValue value && value.TryGetValue<string>(out var text) && text.Length > 0 ? text : null;

    internal static double? Time(this JsonObject from, string name) =>
        from[name] is JsonValue value && value.GetValueKind() == JsonValueKind.Number ? value.GetValue<double>() : null;

    /// <summary>The texts of a member that is one text or a list.</summary>
    internal static string?[] Texts(this JsonObject from, string name) =>
        from[name] is JsonArray list
            ? list.Select(item => item is JsonValue value && value.TryGetValue<string>(out var text) ? text : null).ToArray()
            : [from.Text(name)];
}
