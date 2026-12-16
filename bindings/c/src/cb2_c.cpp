/**
 * The C ABI of cb2 over the C++ library: opaque key handles, malloc'd
 * results, integer codes, claims and rules as JSON text. Every entry
 * point catches everything and reports CB2_INTERNAL (or NULL, for the
 * ones returning a pointer) for what the library never produces itself,
 * and refuses a NULL handle or output pointer with CB2_ARGUMENT.
 *
 * This is the one file a build compiles. It brings the ABI together as a
 * single unit, so that a compiler sees the library once and can drop what
 * no entry point reaches.
 */

#include "library.cpp"
#include "keys.cpp"
#include "raw.cpp"
#include "tokens.cpp"
#include "compact.cpp"
#include "holder.cpp"
