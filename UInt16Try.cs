using System;
public static class Program {
    static ushort[] Build() {
        ushort[] values = new ushort[2];
        values[0] = 65535;
        values[1] = 2;
        return values;
    }
    public static int Main() {
        ushort[] values = Build();
        Console.WriteLine(values[0]);
        Console.WriteLine(values[0] + values[1]);
        Console.WriteLine(values.Length);
        return 0;
    }
}
