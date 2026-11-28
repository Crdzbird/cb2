# cb2 for Android. libcb2_jni.so implements the native methods of
# com.cipherbird.cb2.Native under their JNI names, and its JNI_OnLoad looks
# up com.cipherbird.cb2.Cb2Exception with its (int, String) constructor and
# com.cipherbird.cb2.ReplayCheck with accept(String) by name, so R8 must
# keep those names in every app that uses the AAR.
-keep,includedescriptorclasses class com.cipherbird.cb2.Native {
    native <methods>;
}
-keep class com.cipherbird.cb2.Cb2Exception {
    <init>(int, java.lang.String);
}
-keep interface com.cipherbird.cb2.ReplayCheck {
    boolean accept(java.lang.String);
}
