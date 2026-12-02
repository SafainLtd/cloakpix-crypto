import AVFoundation
import Foundation
import ImageIO

/**
 Location in photos and videos leaving the vault (src/features/vault/location.ts).

 The removal itself is src/core/media/location.ts, in JS, on both platforms: it overwrites the
 location bytes in place and never re-encodes. This file reads the result back with Apple's own
 readers (ImageIO, AVFoundation), an independent check that nothing is left. For photos it also
 has a fallback that rewrites the metadata through ImageIO, still without re-encoding.
 */
enum LocationRemover {
  // MARK: - Photos

  /// True if any image in the file has GPS (EXIF or XMP) or a place name (IPTC or XMP) with a value.
  static func imageHasLocation(at url: URL) throws -> Bool {
    guard let source = CGImageSourceCreateWithURL(url as CFURL, [kCGImageSourceShouldCache: false] as CFDictionary) else {
      throw LocationRemoverError.unreadable
    }
    return imageHasLocation(source)
  }

  /**
   Fallback for photos whose location the JS pass couldn't remove: rewrites all metadata as read,
   minus the location tags, with `CGImageDestinationCopyImageSource`, which copies the compressed
   image data as it is (maker notes such as MakerApple stay). PNG, if ImageIO won't rewrite its EXIF
   that way, is decoded and encoded again: PNG is lossless and the pixels are checked to be identical.
   Returns true when a clean copy replaced the file; throws when it couldn't be made.
   */
  static func removeFromImage(at url: URL) throws -> Bool {
    let sourceOptions = [kCGImageSourceShouldCache: false] as CFDictionary
    guard let source = CGImageSourceCreateWithURL(url as CFURL, sourceOptions) else {
      throw LocationRemoverError.unreadable
    }
    guard let type = CGImageSourceGetType(source), let cleaned = metadataWithoutLocation(source) else {
      throw LocationRemoverError.unsupportedFormat
    }
    // Compressed PNG iTXt XMP cannot be inspected in JS, so allow rewriting PNGs even when ImageIO sees no GPS.
    guard imageHasLocation(source) || (type as String) == "public.png" else { return false }
    // kCGImageMetadataShouldExcludeGPS isn't used alone: ImageIO ignores it for HEIC, PNG and TIFF,
    // and for some JPEGs it drops all EXIF, orientation included.
    let orientation = orientationOf(source)
    let attempts: [(URL) -> Bool] = [
      { copySource(source, type: type, to: $0, metadata: cleaned[0]) },
      { (type as String) == "public.png" && reencodeLossless(source, type: type, metadata: cleaned, to: $0) },
    ]
    for attempt in attempts {
      let temp = siblingTempURL(for: url)
      defer { try? FileManager.default.removeItem(at: temp) }
      guard attempt(temp),
            let check = CGImageSourceCreateWithURL(temp as CFURL, sourceOptions),
            CGImageSourceGetCount(check) == CGImageSourceGetCount(source),
            orientationOf(check) == orientation,
            !imageHasLocation(check)
      else { continue }
      _ = try FileManager.default.replaceItemAt(url, withItemAt: temp)
      return true
    }
    throw LocationRemoverError.stillHasLocation
  }

  private static func imageHasLocation(_ source: CGImageSource) -> Bool {
    for index in 0..<CGImageSourceGetCount(source) {
      if let properties = CGImageSourceCopyPropertiesAtIndex(source, index, nil) as? [CFString: Any] {
        if let gps = properties[kCGImagePropertyGPSDictionary] as? [CFString: Any], gps.values.contains(where: hasValue) {
          return true
        }
        if let iptc = properties[kCGImagePropertyIPTCDictionary] as? [CFString: Any],
           iptcPlaceKeys.contains(where: { iptc[$0].map(hasValue) ?? false }) {
          return true
        }
      }
      if let metadata = CGImageSourceCopyMetadataAtIndex(source, index, nil), metadataHasLocation(metadata) {
        return true
      }
    }
    return false
  }

  /// Blank strings don't count: the JS pass blanks place names in place rather than deleting them.
  private static func hasValue(_ value: Any) -> Bool {
    if let text = value as? String { return !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
    if let list = value as? [Any] { return list.contains(where: hasValue) }
    if let dictionary = value as? [AnyHashable: Any] { return dictionary.values.contains(where: hasValue) }
    return true
  }

  private static let iptcPlaceKeys: [CFString] = [
    kCGImagePropertyIPTCCity,
    kCGImagePropertyIPTCSubLocation,
    kCGImagePropertyIPTCProvinceState,
    kCGImagePropertyIPTCCountryPrimaryLocationName,
    kCGImagePropertyIPTCCountryPrimaryLocationCode,
    kCGImagePropertyIPTCContentLocationName,
    kCGImagePropertyIPTCContentLocationCode,
  ]

  // XMP places, as (namespace, property). GPS in the exif namespaces is matched by prefix below.
  private static let iptcExt = "http://iptc.org/std/Iptc4xmpExt/2008-02-29/"
  private static let xmpPlaces: [(String, String)] = [
    ("http://ns.adobe.com/photoshop/1.0/", "City"),
    ("http://ns.adobe.com/photoshop/1.0/", "State"),
    ("http://ns.adobe.com/photoshop/1.0/", "Country"),
    ("http://iptc.org/std/Iptc4xmpCore/1.0/xmlns/", "Location"),
    ("http://iptc.org/std/Iptc4xmpCore/1.0/xmlns/", "CountryCode"),
    (iptcExt, "LocationCreated"),
    (iptcExt, "LocationShown"),
  ]

  private static func isLocationTag(_ tag: CGImageMetadataTag) -> Bool {
    let namespace = CGImageMetadataTagCopyNamespace(tag) as String? ?? ""
    let name = CGImageMetadataTagCopyName(tag) as String? ?? ""
    if name.hasPrefix("GPS"), namespace == "http://ns.adobe.com/exif/1.0/" || namespace == "http://cipa.jp/exif/1.0/" || namespace == iptcExt {
      return true
    }
    return xmpPlaces.contains(where: { $0.0 == namespace && $0.1 == name })
  }

  private static func metadataHasLocation(_ metadata: CGImageMetadata) -> Bool {
    var found = false
    CGImageMetadataEnumerateTagsUsingBlock(metadata, nil, nil) { _, tag in
      if isLocationTag(tag), let value = CGImageMetadataTagCopyValue(tag) {
        found = hasValue(tagValue(value))
      }
      return !found
    }
    return found
  }

  /// A tag's value as Swift types; structs and arrays hold CGImageMetadataTags.
  private static func tagValue(_ value: CFTypeRef) -> Any {
    if CFGetTypeID(value) == CGImageMetadataTagGetTypeID() {
      // swiftlint:disable:next force_cast
      return CGImageMetadataTagCopyValue(value as! CGImageMetadataTag).map(tagValue) ?? ""
    }
    if let list = value as? [AnyObject] { return list.map { tagValue($0) } }
    if let dictionary = value as? [String: AnyObject] { return dictionary.mapValues { tagValue($0) } }
    return value
  }

  /// Each image's metadata as read, without GPS and place names. nil if any image has none to read.
  private static func metadataWithoutLocation(_ source: CGImageSource) -> [CGImageMetadata]? {
    var result: [CGImageMetadata] = []
    for index in 0..<CGImageSourceGetCount(source) {
      guard let original = CGImageSourceCopyMetadataAtIndex(source, index, nil),
            let copy = CGImageMetadataCreateMutableCopy(original)
      else { return nil }
      var paths: [CFString] = []
      CGImageMetadataEnumerateTagsUsingBlock(copy, nil, nil) { path, tag in
        if isLocationTag(tag) { paths.append(path) }
        return true
      }
      for path in paths {
        CGImageMetadataRemoveTagWithPath(copy, nil, path)
      }
      result.append(copy)
    }
    return result
  }

  private static func orientationOf(_ source: CGImageSource) -> Int {
    let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any]
    return (properties?[kCGImagePropertyOrientation] as? NSNumber)?.intValue ?? 1
  }

  /// Copies the compressed image data as it is, with all metadata replaced by `metadata`.
  private static func copySource(_ source: CGImageSource, type: CFString, to url: URL, metadata: CGImageMetadata) -> Bool {
    // nil when ImageIO reads this format but can't write it (WebP, for one).
    guard let destination = CGImageDestinationCreateWithURL(url as CFURL, type, CGImageSourceGetCount(source), nil) else {
      return false
    }
    let options: [CFString: Any] = [
      kCGImageMetadataShouldExcludeGPS: true,
      kCGImageDestinationMetadata: metadata,
      kCGImageDestinationMergeMetadata: false,
    ]
    // Don't call CGImageDestinationFinalize after this.
    return CGImageDestinationCopyImageSource(destination, source, options as CFDictionary, nil)
  }

  private static func reencodeLossless(_ source: CGImageSource, type: CFString, metadata: [CGImageMetadata], to url: URL) -> Bool {
    let count = CGImageSourceGetCount(source)
    guard let destination = CGImageDestinationCreateWithURL(url as CFURL, type, count, nil) else { return false }
    var originals: [CGImage] = []
    for index in 0..<count {
      guard let image = CGImageSourceCreateImageAtIndex(source, index, nil) else { return false }
      originals.append(image)
      CGImageDestinationAddImageAndMetadata(destination, image, metadata[index], nil)
    }
    guard CGImageDestinationFinalize(destination),
          let check = CGImageSourceCreateWithURL(url as CFURL, nil),
          CGImageSourceGetCount(check) == count
    else { return false }
    for (index, original) in originals.enumerated() {
      guard let copy = CGImageSourceCreateImageAtIndex(check, index, nil), samePixels(original, copy) else { return false }
    }
    return true
  }

  private static func samePixels(_ a: CGImage, _ b: CGImage) -> Bool {
    guard a.width == b.width, a.height == b.height, a.bitsPerPixel == b.bitsPerPixel,
          let da = a.dataProvider?.data, let db = b.dataProvider?.data
    else { return false }
    return (da as Data) == (db as Data)
  }

  // MARK: - Videos

  /// True if the file, or any track in it, carries location in any metadata format AVFoundation reads.
  static func videoHasLocation(at url: URL) async throws -> Bool {
    let asset = AVURLAsset(url: url)
    var items: [AVMetadataItem] = []
    for format in try await asset.load(.availableMetadataFormats) {
      items += try await asset.loadMetadata(for: format)
    }
    for track in try await asset.load(.tracks) {
      items += try await track.load(.metadata)
    }
    return items.contains(where: isLocation)
  }

  private static func isLocation(_ item: AVMetadataItem) -> Bool {
    if item.commonKey == .commonKeyLocation { return true }
    guard let identifier = item.identifier else { return false }
    return identifier == .quickTimeUserDataLocationISO6709 || identifier.rawValue.lowercased().contains("location")
      || identifier.rawValue.hasSuffix("%A9xyz") || identifier.rawValue.hasSuffix("/loci")
  }

  // MARK: -

  /// A temporary file next to `url` (so in Caches/open/, deleted with it), with the same extension.
  private static func siblingTempURL(for url: URL) -> URL {
    let ext = url.pathExtension.isEmpty ? "" : ".\(url.pathExtension)"
    return url.deletingLastPathComponent().appendingPathComponent(".strip-\(UUID().uuidString)\(ext)")
  }
}

enum LocationRemoverError: Error, CustomStringConvertible {
  case unreadable
  case unsupportedFormat
  case stillHasLocation

  var description: String {
    switch self {
    case .unreadable: return "The file couldn't be read."
    case .unsupportedFormat: return "Location can't be removed from this format."
    case .stillHasLocation: return "Location was still there after removing it."
    }
  }
}
