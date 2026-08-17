struct GtBase {
    virtual int evaluate(int value) { return value; }
    virtual ~GtBase() = default;
};

struct GtDerived : GtBase {
    int evaluate(int value) override { return value + 1; }
};

int gt_virtual_call(GtBase &object, int value) {
    return object.evaluate(value);
}
