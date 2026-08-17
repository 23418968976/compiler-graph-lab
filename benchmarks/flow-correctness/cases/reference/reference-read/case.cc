int gt_reference_read(int input) {
    int local = input;
    int &ref = local;
    /*@flow:out_def*/ int out = /*@flow:referent_read*/ ref;
    return out;
}
