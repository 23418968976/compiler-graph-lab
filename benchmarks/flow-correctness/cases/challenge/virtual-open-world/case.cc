struct GtOpenBase {
    virtual int evaluate(int value) { return value; }
};

int gt_virtual_open_world(GtOpenBase &object, int value) {
    return object.evaluate(value);
}
