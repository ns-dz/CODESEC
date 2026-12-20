#include <cstdlib>
void drop(int *p) {
    free(p);
    free(p);
}
