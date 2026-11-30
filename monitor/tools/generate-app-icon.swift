import AppKit

// Original vector artwork for Agent Watch · Anyun Edition (Concept A: "Cloud-Apex A").
// AppKit drawing coordinates: (0, 0) is bottom-left, (1024, 1024) is top-right.
let output = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
let iconset = output.appendingPathComponent("AppIcon.iconset", isDirectory: true)
try FileManager.default.createDirectory(at: iconset, withIntermediateDirectories: true)

func color(_ hex: UInt32, alpha: CGFloat = 1) -> NSColor {
    NSColor(srgbRed: CGFloat((hex >> 16) & 255) / 255,
            green: CGFloat((hex >> 8) & 255) / 255,
            blue: CGFloat(hex & 255) / 255, alpha: alpha)
}

func drawIcon(size: Int) throws -> Data {
    let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: size, pixelsHigh: size,
                                  bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true,
                                  isPlanar: false, colorSpaceName: .deviceRGB,
                                  bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: bitmap)
    let context = NSGraphicsContext.current!.cgContext
    context.setAllowsAntialiasing(true)
    context.setShouldAntialias(true)
    context.scaleBy(x: CGFloat(size) / 1024, y: CGFloat(size) / 1024)

    // 1. macOS squircle tile with deep ocean-slate gradient
    let tile = NSBezierPath(roundedRect: NSRect(x: 72, y: 72, width: 880, height: 880),
                            xRadius: 202, yRadius: 202)
    context.saveGState()
    context.setShadow(offset: CGSize(width: 0, height: -12), blur: 28,
                      color: color(0x091620, alpha: 0.28).cgColor)
    color(0x132735).setFill()
    tile.fill()
    context.restoreGState()
    NSGradient(starting: color(0x213E52), ending: color(0x0D1D28))!
        .draw(in: tile, angle: -90)

    // Subtle ambient radial glow in upper-center
    context.saveGState()
    tile.addClip()
    let glowRect = NSRect(x: 192, y: 340, width: 640, height: 540)
    let glowPath = NSBezierPath(ovalIn: glowRect)
    NSGradient(starting: color(0x4CC2AB, alpha: 0.16), ending: color(0x132735, alpha: 0.0))!
        .draw(in: glowPath, relativeCenterPosition: .zero)
    context.restoreGState()

    // Crisp rim highlight
    let edge = NSBezierPath(roundedRect: NSRect(x: 75, y: 75, width: 874, height: 874),
                            xRadius: 199, yRadius: 199)
    color(0x9CDACB, alpha: 0.26).setStroke()
    edge.lineWidth = 3.5
    edge.stroke()

    // 2. Optically centered pure-graphic 'A' dual-wing peak (no text inside icon per Apple HIG)
    let apex = NSBezierPath()
    apex.move(to: NSPoint(x: 512, y: 812))
    apex.line(to: NSPoint(x: 224, y: 214))
    apex.line(to: NSPoint(x: 358, y: 214))
    apex.line(to: NSPoint(x: 512, y: 556))
    apex.line(to: NSPoint(x: 666, y: 214))
    apex.line(to: NSPoint(x: 800, y: 214))
    apex.close()

    context.saveGState()
    context.setShadow(offset: CGSize(width: 0, height: -14), blur: 26,
                      color: color(0x06131C, alpha: 0.42).cgColor)
    color(0x6ED4BE).setFill()
    apex.fill()
    context.restoreGState()

    NSGradient(starting: color(0xB8F1E2), ending: color(0x3BA692))!
        .draw(in: apex, angle: -90)

    // Apex core spark dot near top peak
    let dotRect = NSRect(x: 512 - 26, y: 662 - 26, width: 52, height: 52)
    color(0x112533).setFill()
    NSBezierPath(ovalIn: dotRect).fill()

    // 3. Dark channel trench behind the cloud-tunnel ribbon for crisp separation
    let ribbon = NSBezierPath()
    ribbon.move(to: NSPoint(x: 196, y: 382))
    ribbon.curve(to: NSPoint(x: 526, y: 408),
                 controlPoint1: NSPoint(x: 306, y: 468),
                 controlPoint2: NSPoint(x: 418, y: 462))
    ribbon.curve(to: NSPoint(x: 828, y: 470),
                 controlPoint1: NSPoint(x: 634, y: 354),
                 controlPoint2: NSPoint(x: 736, y: 378))
    ribbon.lineCapStyle = .round
    ribbon.lineJoinStyle = .round

    ribbon.lineWidth = 90
    color(0x132837).setStroke()
    ribbon.stroke()

    // Luminous cloud-tunnel ribbon stroke
    context.saveGState()
    context.setShadow(offset: CGSize(width: 0, height: -6), blur: 16,
                      color: color(0x5BB6FF, alpha: 0.35).cgColor)
    ribbon.lineWidth = 56
    color(0xF3FAFF).setStroke()
    ribbon.stroke()
    context.restoreGState()

    ribbon.lineWidth = 23
    color(0x7CC8FF, alpha: 0.55).setStroke()
    ribbon.stroke()

    NSGraphicsContext.restoreGraphicsState()
    guard let data = bitmap.representation(using: .png, properties: [:]) else {
        throw NSError(domain: "ClaudeWatchIcon", code: 1)
    }
    return data
}

let sizes: [(String, Int)] = [
    ("icon_16x16.png", 16), ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32), ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128), ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256), ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512), ("icon_512x512@2x.png", 1024)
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
