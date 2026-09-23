pub struct Date{
    pub day: u32,
    pub month: u32,
    pub year: u32
}


fn main(dob: Date, threshold_date: pub Date) {
    let mut flag = 1; // 1 if dob after threshold_date, 0 otherwise
    if (dob.year<threshold_date.year){
        flag = 0;
    }
    else if (dob.year==threshold_date.year) & (dob.month<=threshold_date.month){
        if (dob.month<threshold_date.month){
            flag = 0;
        }
        else if (dob.day<=threshold_date.day){
            flag=0;
        }
    }
    assert(flag == 0);
}

#[test]
fn test_main() {
    let dob = Date { day: 1, month: 1, year: 2000 };
    let threshold_date = Date { day: 1, month: 1, year: 2008 };

    main(dob,threshold_date);

    // Uncomment to make test fail
    // main(1, 1);
}
