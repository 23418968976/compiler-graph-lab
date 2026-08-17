int gt_sequence_kill(int a, int b) {
    /*@flow:x_first*/ int x = a;
    /*@flow:x_second*/ x = b;
    return /*@flow:x_read*/ x;
}
