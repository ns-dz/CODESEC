#include <stdio.h>
char *make_tmp(void) {
    return tmpnam(NULL);
}
