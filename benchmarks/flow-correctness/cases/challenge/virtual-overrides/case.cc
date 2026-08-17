struct GtMultiBase {
    virtual int evaluate(int first, int second) { return first; }
};

struct GtUseFirst : GtMultiBase {
    int evaluate(int first, int second) override { return first; }
};

struct GtUseSecond : GtMultiBase {
    int evaluate(int first, int second) override { return second; }
};

int gt_virtual_overrides(GtMultiBase &object, int first, int second) {
    return object.evaluate(first, second);
}
