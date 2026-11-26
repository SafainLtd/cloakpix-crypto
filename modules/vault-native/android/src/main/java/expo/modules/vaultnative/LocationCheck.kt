package expo.modules.vaultnative

import android.media.MediaMetadataRetriever
import androidx.exifinterface.media.ExifInterface
import java.io.File

/**
 * Reads a photo or video leaving the vault back with Android's own readers, to check that no location
 * is left. The removal itself is src/core/media/location.ts (JS, same on iOS): it overwrites location
 * bytes in place and never re-encodes. This is an independent second look. See ios/LocationRemover.swift.
 */
internal object LocationCheck {
  private val gpsTags = listOf(
    ExifInterface.TAG_GPS_LATITUDE,
    ExifInterface.TAG_GPS_LONGITUDE,
    ExifInterface.TAG_GPS_ALTITUDE,
    ExifInterface.TAG_GPS_DEST_LATITUDE,
    ExifInterface.TAG_GPS_DEST_LONGITUDE,
    ExifInterface.TAG_GPS_AREA_INFORMATION,
    ExifInterface.TAG_GPS_IMG_DIRECTION,
    ExifInterface.TAG_GPS_SPEED,
  )

  // Same properties as XMP_LOCATION in location.ts, with a value that isn't blank: attribute
  // values with a character in them, or element content that starts with text or a child element.
  private const val XMP_NAMES =
    "(?:[\\w-]+:GPS[A-Za-z]+|photoshop:(?:City|State|Country)|Iptc4xmpCore:(?:Location|CountryCode)|" +
      "Iptc4xmpExt:(?:LocationCreated|LocationShown|City|CountryName|CountryCode|ProvinceState|Sublocation|WorldRegion|LocationName|LocationId))"
  private val xmpAttribute = Regex("$XMP_NAMES\\s*=\\s*([\"'])\\s*[^\"'\\s]")
  private val xmpElement = Regex("<$XMP_NAMES(?:\\s[^>]*)?(?<!/)>\\s*(?:<(?!/)|[^<\\s])")

  fun imageHasLocation(file: File): Boolean {
    val exif = ExifInterface(file)
    if (exif.latLong != null) return true
    if (gpsTags.any { !exif.getAttribute(it).isNullOrBlank() }) return true
    val xmp = exif.getAttributeBytes(ExifInterface.TAG_XMP)?.toString(Charsets.UTF_8) ?: return false
    return xmpAttribute.containsMatchIn(xmp) || xmpElement.containsMatchIn(xmp)
  }

  fun videoHasLocation(file: File): Boolean {
    val retriever = MediaMetadataRetriever()
    try {
      retriever.setDataSource(file.path)
      return !retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_LOCATION).isNullOrBlank()
    } finally {
      retriever.release()
    }
  }
}
