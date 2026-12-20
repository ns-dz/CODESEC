#include <stdlib.h>
void touch(int *p) {
    free(p);
    *p = 42;
}
