namespace TsubasaSharp.V1.Desktop.Core.Presentation;

/// <summary>A ready-to-bind localized heading and body pair.</summary>
public sealed record TextSection(string Title, string Body);

/// <summary>A label/value pair for the dashboard's deliberately blank metric tiles.</summary>
public sealed record MetricItem(string Label, string Value);
