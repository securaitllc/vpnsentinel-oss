using CsvHelper;
using CsvHelper.Configuration;
using CsvHelper.TypeConversion;

namespace VpnSentinel;

/// <summary>CsvHelper string converter that neutralizes spreadsheet formula injection: any cell starting
/// with = + - @ (or a control char a spreadsheet treats as a formula lead) is prefixed with an apostrophe
/// so Excel/Sheets render it as text instead of executing it. Register on the writer before WriteRecords:
/// <c>csv.Context.TypeConverterCache.AddConverter&lt;string&gt;(new CsvInjectionGuard());</c></summary>
public sealed class CsvInjectionGuard : StringConverter
{
    public override string? ConvertToString(object? value, IWriterRow row, MemberMapData memberMapData)
    {
        var s = base.ConvertToString(value, row, memberMapData);
        if (!string.IsNullOrEmpty(s) && s[0] is '=' or '+' or '-' or '@' or '\t' or '\r' or '\n')
            return "'" + s;
        return s;
    }
}
