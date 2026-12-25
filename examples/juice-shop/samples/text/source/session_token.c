#include <string.h>

void derive(unsigned char *out);
void sign_order(const unsigned char *key);

/* The key stays on the stack: the compiler may drop the final memset. */
void issue_session(void) {
    unsigned char session_key[32];
    derive(session_key);
    sign_order(session_key);
    memset(session_key, 0, sizeof(session_key));
}
