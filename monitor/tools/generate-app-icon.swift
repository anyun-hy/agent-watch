import AppKit

// Original vector artwork for Agent Watch ("Prism Shield & AI Sentinel Core"):
// Apple HIG 824x824 porcelain-glass squircle tile on a 1024x1024 canvas, housing
// a 3D faceted sapphire-to-teal Seatbelt security shield and luminous 4-point AI star.
let output = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
let iconset = output.appendingPathComponent("AppIcon.iconset", isDirectory: true)
try FileManager.default.createDirectory(at: iconset, withIntermediateDirectories: true)

func color(_ hex: UInt32, alpha: CGFloat = 1) -> NSColor {
    NSColor(
        srgbRed: CGFloat((hex >> 16) & 255) / 255,
        green: CGFloat((hex >> 8) & 255) / 255,
        blue: CGFloat(hex & 255) / 255,
        alpha: alpha
    )
}

func shieldBezierPath(inset: CGFloat = 0) -> NSBezierPath {
    let topY: CGFloat = 804 - inset * 1.05
    let shoulderY: CGFloat = 696 - inset * 0.65
    let bottomY: CGFloat = 216 + inset * 1.15
    let halfW: CGFloat = 242 - inset * 0.96
    let path = NSBezierPath()
    path.move(to: NSPoint(x: 512, y: topY))
    path.curve(
        to: NSPoint(x: 512 + halfW, y: shoulderY),
        controlPoint1: NSPoint(x: 586, y: topY - 40),
        controlPoint2: NSPoint(x: 668 - inset * 0.5, y: shoulderY + 24)
    )
    path.curve(
        to: NSPoint(x: 512, y: bottomY),
        controlPoint1: NSPoint(x: 512 + halfW, y: 446),
        controlPoint2: NSPoint(x: 646 - inset * 0.5, y: 298 + inset * 0.6)
    )
    path.curve(
        to: NSPoint(x: 512 - halfW, y: shoulderY),
        controlPoint1: NSPoint(x: 378 + inset * 0.5, y: 298 + inset * 0.6),
        controlPoint2: NSPoint(x: 512 - halfW, y: 446)
    )
    path.curve(
        to: NSPoint(x: 512, y: topY),
        controlPoint1: NSPoint(x: 356 + inset * 0.5, y: shoulderY + 24),
        controlPoint2: NSPoint(x: 438, y: topY - 40)
    )
    path.close()
    return path
}

func drawIcon(size: Int) throws -> Data {
    let bitmap = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: size,
        pixelsHigh: size,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    )!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: bitmap)
    let context = NSGraphicsContext.current!.cgContext
    context.setAllowsAntialiasing(true)
    context.setShouldAntialias(true)
    context.scaleBy(x: CGFloat(size) / 1024, y: CGFloat(size) / 1024)

    // 1. Apple HIG 824x824 porcelain-glass squircle tile
    let tile = NSBezierPath(
        roundedRect: NSRect(x: 100, y: 100, width: 824, height: 824),
        xRadius: 186,
        yRadius: 186
    )
    context.saveGState()
    context.setShadow(
        offset: CGSize(width: 0, height: -14),
        blur: 28,
        color: color(0x0F1C34, alpha: 0.20).cgColor
    )
    color(0xF5F8FD).setFill()
    tile.fill()
    context.restoreGState()

    NSGradient(
        colors: [color(0xFFFFFF), color(0xF4F8FD), color(0xE6EFFA)]
    )!.draw(in: tile, angle: -90)

    let tileBorder = NSBezierPath(
        roundedRect: NSRect(x: 101.5, y: 101.5, width: 821, height: 821),
        xRadius: 184.5,
        yRadius: 184.5
    )
    color(0xC6D5EA, alpha: 0.85).setStroke()
    tileBorder.lineWidth = 3.0
    tileBorder.stroke()

    // 2. Faceted 3D Sapphire-to-Teal Seatbelt shield
    let shield = shieldBezierPath()
    context.saveGState()
    context.setShadow(
        offset: CGSize(width: 0, height: -16),
        blur: 32,
        color: color(0x0B3B8C, alpha: 0.28).cgColor
    )
    color(0x0284C7).setFill()
    shield.fill()
    context.restoreGState()

    NSGradient(
        colors: [color(0x1D4ED8), color(0x0284C7), color(0x0D9488)]
    )!.draw(in: shield, angle: -65)

    // Left 3D light facet sheen
    context.saveGState()
    shield.addClip()
    color(0xFFFFFF, alpha: 0.08).setFill()
    NSBezierPath(rect: NSRect(x: 200, y: 200, width: 312, height: 640)).fill()
    context.restoreGState()

    // Inner glass bevel contour
    let innerShield = shieldBezierPath(inset: 28)
    color(0xFFFFFF, alpha: 0.28).setStroke()
    innerShield.lineWidth = 4.5
    innerShield.stroke()

    // 3. Guardian orbital ring + pure-white 4-point AI star core
    let cx: CGFloat = 512
    let cy: CGFloat = 520
    let orbit = NSBezierPath(ovalIn: NSRect(x: cx - 126, y: cy - 126, width: 252, height: 252))
    color(0xFFFFFF, alpha: 0.24).setStroke()
    orbit.lineWidth = 6.0
    orbit.stroke()

    let star = NSBezierPath()
    let rOuter: CGFloat = 122
    let rWaist: CGFloat = 28
    star.move(to: NSPoint(x: cx, y: cy + rOuter))
    star.curve(
        to: NSPoint(x: cx + rOuter, y: cy),
        controlPoint1: NSPoint(x: cx + rWaist, y: cy + rWaist),
        controlPoint2: NSPoint(x: cx + rWaist, y: cy + rWaist)
    )
    star.curve(
        to: NSPoint(x: cx, y: cy - rOuter),
        controlPoint1: NSPoint(x: cx + rWaist, y: cy - rWaist),
        controlPoint2: NSPoint(x: cx + rWaist, y: cy - rWaist)
    )
    star.curve(
        to: NSPoint(x: cx - rOuter, y: cy),
        controlPoint1: NSPoint(x: cx - rWaist, y: cy - rWaist),
        controlPoint2: NSPoint(x: cx - rWaist, y: cy - rWaist)
    )
    star.curve(
        to: NSPoint(x: cx, y: cy + rOuter),
        controlPoint1: NSPoint(x: cx - rWaist, y: cy + rWaist),
        controlPoint2: NSPoint(x: cx - rWaist, y: cy + rWaist)
    )
    star.close()

    context.saveGState()
    context.setShadow(
        offset: .zero,
        blur: 22,
        color: color(0xBAE6FD, alpha: 0.65).cgColor
    )
    color(0xFFFFFF).setFill()
    star.fill()
    context.restoreGState()

    color(0x0369A1).setFill()
    NSBezierPath(ovalIn: NSRect(x: cx - 13, y: cy - 13, width: 26, height: 26)).fill()

    NSGraphicsContext.restoreGraphicsState()
    guard let data = bitmap.representation(using: .png, properties: [:]) else {
        throw NSError(domain: "AgentWatchIcon", code: 1)
    }
    return data
}

let sizes: [(String, Int)] = [
    ("icon_16x16.png", 16), ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32), ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128), ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256), ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512), ("icon_512x512@2x.png", 1024),
]
for (name, size) in sizes {
    let data = try drawIcon(size: size)
    try data.write(to: iconset.appendingPathComponent(name))
    if size == 1024 { try data.write(to: output.appendingPathComponent("AppIcon.png")) }
}
let task = Process()
task.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
task.arguments = ["-c", "icns", iconset.path, "-o", output.appendingPathComponent("AppIcon.icns").path]
try task.run()
task.waitUntilExit()
guard task.terminationStatus == 0 else { exit(task.terminationStatus) }
print("Generated AppIcon.icns and 16–1024 px icon set")
