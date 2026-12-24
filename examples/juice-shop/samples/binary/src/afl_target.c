/* Fuzzing target: reads a file (argv[1]) or stdin, aborts on the magic "LAB!". */
#include <stdio.h>
#include <stdlib.h>

static void parse(const unsigned char *p, size_t n) {
  /* One branch per byte so coverage-guided fuzzing can find the magic. */
  if (n >= 4 && p[0] == 'L')
    if (p[1] == 'A')
      if (p[2] == 'B')
        if (p[3] == '!')
          abort();
}

int main(int argc, char **argv) {
  static unsigned char buf[4096];
  FILE *in = argc > 1 ? fopen(argv[1], "rb") : stdin;
  if (!in) {
    perror("open");
    return 2;
  }
  size_t n = fread(buf, 1, sizeof buf, in);
  if (in != stdin)
    fclose(in);
  parse(buf, n);
  printf("read %zu bytes\n", n);
  return 0;
}
