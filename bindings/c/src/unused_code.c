/**
 * Keeps code cb2 never runs out of an engine that links libsodium and the
 * C++ runtime statically.
 *
 * sodium_init picks the fastest version of every algorithm libsodium has,
 * and so pulls in the code of Argon2, BLAKE2b, Poly1305, Salsa20 and AEGIS
 * although no cb2 format uses them. The functions below take the place of
 * the ones that pick for those five, and the linker leaves the rest of
 * them out. If cb2 ever came to use one of the five, its real object file
 * would be linked after all and the link would stop on a duplicate symbol,
 * so a wrong entry here cannot turn into wrong behaviour.
 *
 * The C++ runtime of Linux, MinGW and older Android NDKs carries a name
 * demangler, about 130 KB, to print the type of an exception nobody
 * caught. Every function of cb2_c.h catches what is thrown below it, so
 * __cxa_demangle reports here that it has no name to give, and the
 * runtime prints the name as it is. Apple systems share the runtime.
 */

#include <stddef.h>

int _crypto_pwhash_argon2_pick_best_implementation(void);
int _crypto_generichash_blake2b_pick_best_implementation(void);
int _crypto_onetimeauth_poly1305_pick_best_implementation(void);
int _crypto_stream_salsa20_pick_best_implementation(void);
int _crypto_aead_aegis128l_pick_best_implementation(void);
int _crypto_aead_aegis256_pick_best_implementation(void);

int _crypto_pwhash_argon2_pick_best_implementation(void) { return 0; }
int _crypto_generichash_blake2b_pick_best_implementation(void) { return 0; }
int _crypto_onetimeauth_poly1305_pick_best_implementation(void) { return 0; }
int _crypto_stream_salsa20_pick_best_implementation(void) { return 0; }
int _crypto_aead_aegis128l_pick_best_implementation(void) { return 0; }
int _crypto_aead_aegis256_pick_best_implementation(void) { return 0; }

#ifndef __APPLE__
char *__cxa_demangle(const char *name, char *buffer, size_t *length, int *status);

char *__cxa_demangle(const char *name, char *buffer, size_t *length, int *status) {
    (void)name;
    (void)buffer;
    (void)length;
    if (status != NULL) {
        *status = -2;
    }
    return NULL;
}
#endif
