#define _DEFAULT_SOURCE
#include <string.h>
#include <strings.h>

void derive(unsigned char *out);
void sign_order(const unsigned char *key);

void issue_session(void) {
    unsigned char session_key[32];
    derive(session_key);
    sign_order(session_key);
    explicit_bzero(session_key, sizeof(session_key));
}
