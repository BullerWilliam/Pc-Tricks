using System;
public static class Program {
    static double Wave(double value) { return Math.Sin(value) + Math.Log(value); }
    public static int Main(string[] args) {
        double first = double.Parse(args[0]);
        double second = double.Parse(args[1]);
        Console.WriteLine(Wave(first));
        Console.WriteLine(Math.Atan2(first, second));
        Console.WriteLine(Math.Log(16.0, 2.0));
        return 0;
    }
}
