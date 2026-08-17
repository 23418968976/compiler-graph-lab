int gt_loop_join(int n, int a, int b) {
    /*@flow:x_init*/ int x = a;
    while (/*@flow:n_update*/ n-- > 0) {
        /*@flow:x_loop*/ x = b;
    }
    return /*@flow:x_return*/ x;
}
