int gt_global_value;

int gt_global_write_read(int input) {
    /*@flow:global_write*/ gt_global_value = input;
    /*@flow:out_def*/ int out = /*@flow:global_read*/ gt_global_value;
    return /*@flow:out_read*/ out;
}
