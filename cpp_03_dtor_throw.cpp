class Resource {
public:
    ~Resource() {
        throw 1;
    }
};
