// Copyright © Erickson Lopez. MIT License.

using System;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Threading.Tasks;
using EricksonLopez.Security.Sample.Levels;

namespace EricksonLopez.Security.Showcase;

internal static class Program
{
    private static readonly ILevel[] Levels =
    [
        new Level0_Conceptual(),
        new Level1_QuickStart(),
        new Level2_FullConfiguration(),
        new Level3_RealWorldUseCases(),
        new Level4_AdvancedIntegration(),
        new Level5_ProtocolsAndCeremonies(),
        new Level6_ErrorHandlingAndResilience(),
        new Level7_ScalabilityAndPerformance(),
        new Level8_CustomizationAndExtensibility(),
        new Level9_ExtensionsAndCloudKms(),
        new Level10_EnterpriseZeroTrust(),
        new Level11_ComprehensiveApiCoverage(),
    ];

    public static async Task<int> Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;

        if (args.Length > 0)
        {
            foreach (var arg in args)
            {
                if (string.Equals(arg, "--help", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(arg, "-h", StringComparison.OrdinalIgnoreCase))
                {
                    PrintHelp();
                    return 0;
                }

                if (string.Equals(arg, "--all", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(arg, "-a", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(arg, "all", StringComparison.OrdinalIgnoreCase))
                {
                    return await RunAllLevelsAsync();
                }
            }

            foreach (var arg in args)
            {
                if (!await ExecuteLevelByOptionAsync(arg.Trim().ToUpperInvariant()))
                {
                    Console.Error.WriteLine($"Unknown showcase option '{arg}'. Use '--help' for usage.");
                    return 1;
                }
            }

            return 0;
        }

        if (Console.IsInputRedirected)
        {
            return await RunAllLevelsAsync();
        }

        while (true)
        {
            PrintHeader();
            PrintMenu();
            Console.Write(" Enter an option: ");

            string? input = Console.ReadLine()?.Trim().ToUpperInvariant();
            if (input is null or "Q")
            {
                break;
            }

            try
            {
                if (!await ExecuteLevelByOptionAsync(input))
                {
                    Console.WriteLine("Invalid option. Please try again.");
                }
            }
            catch (Exception ex)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.Error.WriteLine($"\n[ERROR]: {ex.Message}");
                Console.ResetColor();
            }
        }

        return 0;
    }

    private static async Task<bool> ExecuteLevelByOptionAsync(string option)
    {
        if (string.Equals(option, "A", StringComparison.Ordinal))
        {
            int exitCode = await RunAllLevelsAsync();
            return exitCode == 0;
        }

        if (!int.TryParse(option, NumberStyles.Integer, CultureInfo.InvariantCulture, out int levelNum))
        {
            return false;
        }

        foreach (var level in Levels)
        {
            if (level.LevelNumber == levelNum)
            {
                await level.RunAsync();
                return true;
            }
        }

        return false;
    }

    private static void PrintHelp()
    {
        PrintHeader();
        Console.WriteLine(" Usage:");
        Console.WriteLine("   dotnet run --project samples/EricksonLopez.Security.Showcase/EricksonLopez.Security.Showcase.csproj -- --all");
        Console.WriteLine("   dotnet run --project samples/EricksonLopez.Security.Showcase/EricksonLopez.Security.Showcase.csproj -- 0 3 11");
        Console.WriteLine("   dotnet run --project samples/EricksonLopez.Security.Showcase/EricksonLopez.Security.Showcase.csproj -- --help\n");
        PrintMenu();
    }

    private static void PrintMenu()
    {
        Console.WriteLine(" Select a pedagogical level to execute:");
        Console.WriteLine(" ─────────────────────────────────────────────────────────────────────────────");
        foreach (var level in Levels)
        {
            Console.WriteLine($" [{level.LevelNumber,-2}] Level {level.LevelNumber,-2} — {level.Title}");
        }

        Console.WriteLine(" [A]  Run ALL levels sequentially (--all)");
        Console.WriteLine(" [Q]  Quit");
        Console.WriteLine(" ─────────────────────────────────────────────────────────────────────────────");
    }

    private static async Task<int> RunAllLevelsAsync()
    {
        PrintHeader();
        Console.WriteLine(" >> RUNNING FULL SECURITY SHOWCASE (LEVELS 0 THROUGH 11) <<\n");
        var sw = Stopwatch.StartNew();

        try
        {
            foreach (var level in Levels)
            {
                var levelSw = Stopwatch.StartNew();
                await level.RunAsync();
                levelSw.Stop();
                Console.WriteLine($"  [PASS] Level {level.LevelNumber:00} ({level.Title}) completed in {levelSw.ElapsedMilliseconds} ms.");
            }
        }
        catch (Exception ex)
        {
            sw.Stop();
            Console.ForegroundColor = ConsoleColor.Red;
            Console.Error.WriteLine($"\n[FAIL] Showcase aborted after {sw.ElapsedMilliseconds} ms: {ex}");
            Console.ResetColor();
            return 1;
        }

        sw.Stop();
        Console.WriteLine("\n================================================================================");
        Console.WriteLine($" [OK] SECURITY SHOWCASE COMPLETED in {sw.ElapsedMilliseconds} ms WITH ZERO ERRORS");
        Console.WriteLine("================================================================================\n");
        return 0;
    }

    private static void PrintHeader()
    {
        try
        {
            if (!Console.IsOutputRedirected)
            {
                Console.Clear();
            }
        }
        catch
        {
            // Ignore when running in non-interactive terminal
        }

        Console.ForegroundColor = ConsoleColor.Red;
        Console.WriteLine(@"╔══════════════════════════════════════════════════════════════════════════════╗");
        Console.WriteLine(@"║                   ERICKSONLOPEZ.SECURITY — OFFICIAL SHOWCASE                 ║");
        Console.WriteLine(@"║            Executable Reference Implementation & Progressive API Guide       ║");
        Console.WriteLine(@"╚══════════════════════════════════════════════════════════════════════════════╝");
        Console.ResetColor();
    }
}
