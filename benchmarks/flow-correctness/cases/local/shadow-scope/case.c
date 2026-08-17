int gt_shadow_scope(int input) {
    /*@flow:outer_def*/ int outer = input;
    {
        /*@flow:inner_def*/ int inner = 42;
        /*@flow:copy_def*/ int copy = /*@flow:inner_read*/ inner;
        (void)/*@flow:copy_read*/ copy;
    }
    /*@flow:out_def*/ int out = /*@flow:outer_read*/ outer;
    return /*@flow:out_read*/ out;
}
