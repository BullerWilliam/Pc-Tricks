using System;
class UInt16ScalarTry {
    static ushort ParseValue(string text) { return ushort.Parse(text); }
    static void Main() {
        Console.WriteLine(ushort.Parse("65535"));
        Console.WriteLine(ParseValue("16"));
    }
}
