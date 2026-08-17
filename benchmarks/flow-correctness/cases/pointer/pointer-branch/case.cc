int gt_pointer_branch(int cond, int x, int y) {
    int *p;
    if (cond) {
        p = &x;
    } else {
        p = &y;
    }
    /*@flow:out_def*/ int out = /*@flow:pointee_read*/ *p;
    return out;
}
