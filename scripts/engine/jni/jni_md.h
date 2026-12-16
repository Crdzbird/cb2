/**
 * The part of the JNI headers that differs between systems, for all the
 * 64-bit computers the Java package supports, so that one JDK is enough to
 * build for every one of them.
 */

#ifndef CB2_JNI_MD_H
#define CB2_JNI_MD_H

#ifdef _WIN32
#define JNIEXPORT __declspec(dllexport)
#define JNIIMPORT __declspec(dllimport)
#define JNICALL __stdcall
#else
#define JNIEXPORT __attribute__((visibility("default")))
#define JNIIMPORT __attribute__((visibility("default")))
#define JNICALL
#endif

typedef int jint;
typedef long long jlong;
typedef signed char jbyte;

#endif
