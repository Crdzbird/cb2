dnl The extension links the engine, the C library of cb2 with libsodium,
dnl BLAKE3 and liboqs inside, from the folder engines beside this file, which
dnl the package has for every platform it supports. On Linux its names stay
dnl inside the extension, so they never meet those of the extension sodium.

PHP_ARG_ENABLE([cb2],
  [whether to enable cb2 tokens],
  [AS_HELP_STRING([--enable-cb2], [Enable cb2 tokens])],
  [yes])

PHP_ARG_WITH([cb2-library],
  [for a cb2 C library of your own],
  [AS_HELP_STRING([--with-cb2-library=DIR],
    [Link libcb2_c from DIR/lib in place of the engine in the package, for a platform it has none for])],
  [no],
  [no])

if test "$PHP_CB2" != "no"; then
  AC_DEFINE([PHP_CB2_VERSION], ["0.5.0"], [The version of the extension])
  PHP_NEW_EXTENSION([cb2], [cb2.c src/keys.c src/result.c src/rules.c src/tokens.c], [$ext_shared],, [-Wall -Wextra -Wno-unused-parameter -fvisibility=hidden])
  PHP_ADD_BUILD_DIR([$ext_builddir/src])
  if test "$PHP_CB2_LIBRARY" != "no"; then
    PHP_ADD_INCLUDE([$PHP_CB2_LIBRARY/include])
    PHP_ADD_LIBRARY_WITH_PATH([cb2_c], [$PHP_CB2_LIBRARY/lib], [CB2_SHARED_LIBADD])
  else
    AC_CANONICAL_HOST
    AS_CASE([$host],
      [aarch64-*-darwin*|arm64-*-darwin*], [cb2_engine=macosx-arm64; cb2_system="-lc++"],
      [x86_64-*-darwin*], [cb2_engine=macosx-x86_64; cb2_system="-lc++"],
      [*-musl*], [cb2_engine=none],
      [aarch64-*-linux*], [cb2_engine=linux-aarch64; cb2_system="-lm -lpthread -Wl,--exclude-libs,ALL"],
      [x86_64-*-linux*], [cb2_engine=linux-x86_64; cb2_system="-lm -lpthread -Wl,--exclude-libs,ALL"],
      [cb2_engine=none])
    cb2_library="$ext_srcdir/engines/$cb2_engine/libcb2_c.a"
    AS_IF([test ! -f "$cb2_library"],
      [AC_MSG_ERROR([the package has no engine for $host. Build the C library, bindings/c in https://github.com/Crdzbird/cb2, and name its folder with --with-cb2-library])])
    PHP_ADD_INCLUDE([$ext_srcdir/engines])
    CB2_SHARED_LIBADD="$cb2_library $cb2_system"
  fi
  PHP_SUBST([CB2_SHARED_LIBADD])
  PHP_ADD_EXTENSION_DEP([cb2], [json])
fi
