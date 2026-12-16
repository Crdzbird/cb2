/**
 * The random bytes of the WebAssembly engine, in place of the file of
 * libsodium that provides them elsewhere. That file calls into JavaScript
 * once for every byte; this one asks for a whole buffer at a time, which
 * Emscripten fills with crypto.getRandomValues. There is no weaker
 * fallback: without a random source the call stops the engine.
 *
 * Only what the engine links is here. Anything else of libsodium's file
 * would bring that file in, and the link would stop on duplicate symbols.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

enum { LARGEST_REQUEST = 256 };

void randombytes_stir(void);
void randombytes_buf(void *buffer, size_t size);

void randombytes_stir(void) {}

void randombytes_buf(void *buffer, size_t size) {
    uint8_t *next = buffer;
    while (size > 0) {
        const size_t part = size < LARGEST_REQUEST ? size : LARGEST_REQUEST;
        if (getentropy(next, part) != 0) {
            abort();
        }
        next += part;
        size -= part;
    }
}
