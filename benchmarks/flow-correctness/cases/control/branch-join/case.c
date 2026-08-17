int gt_branch_join(int cond, int a, int b) {
    /*@flow:x_init*/ int x = a;
    if (cond) {
        /*@flow:x_branch*/ x = b;
    }
    return /*@flow:x_return*/ x;
}
