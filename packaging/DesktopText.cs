using System;
using System.Drawing;

// English-only Windows images may lack all of the optional Chinese fonts.
// Never install a system font or rely on network font downloads during setup.
internal static class DesktopText {
    static readonly string chinese = FindChineseFace();
    internal static bool English = chinese == null;
    internal static string Face { get { return English ? "Segoe UI" : chinese; } }
    internal static string Pick(string zh, string en) { return English ? en : zh; }

    static string FindChineseFace() {
        foreach (var name in new[] { "Microsoft YaHei UI", "Microsoft YaHei", "SimSun", "Noto Sans CJK SC" }) {
            try {
                using (var family = new FontFamily(name))
                    if (family.IsStyleAvailable(FontStyle.Regular)) return name;
            } catch (ArgumentException) { /* Font is absent. */ }
        }
        return null;
    }
}
