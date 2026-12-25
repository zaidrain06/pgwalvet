use pgwalvet_core::{inspect_bytes, BLCKSZ};
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn arbitrary_8kb_buffer_never_panics(data in proptest::collection::vec(any::<u8>(), BLCKSZ)) {
        let rep = inspect_bytes(&data, 0);
        prop_assert_eq!(rep.total_bytes, BLCKSZ);
    }

    #[test]
    fn arbitrary_unaligned_buffer_never_panics(data in proptest::collection::vec(any::<u8>(), 0..9000)) {
        let rep = inspect_bytes(&data, 7);
        prop_assert_eq!(rep.total_bytes, data.len());
    }
}
