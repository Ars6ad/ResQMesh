# JNA (Java Native Access) keep rules for LazySodium reflection and native bindings
-keep class com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.Structure {
    public <fields>;
    protected <fields>;
    <methods>;
}
-keepclassmembers class * implements com.sun.jna.Library {
    public <methods>;
}
-keepclasseswithmembernames class * {
    native <methods>;
}

# LazySodium Android keep rules
-keep class com.goterl.lazysodium.** { *; }
-keep interface com.goterl.lazysodium.** { *; }
-keepclassmembers class com.goterl.lazysodium.** { *; }

# Desktop-only AWT classes referenced optionally by JNA Native$AWT (unused on Android)
-dontwarn java.awt.Component
-dontwarn java.awt.GraphicsEnvironment
-dontwarn java.awt.HeadlessException
-dontwarn java.awt.Window
