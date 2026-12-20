#include <string>
std::string build(const std::string &id) {
    return "SELECT * FROM users WHERE id = " + id;
}
