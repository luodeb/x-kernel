// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

use kerrno::KError;
use unittest::{assert, assert_eq, def_test};
use unittest_support::TestUserArray;

use super::*;

/// Issues `agent_ctl(cmd, attr, size)` for a command that never forks.
fn agent_ctl_call(cmd: u64, attr: usize, size: usize) -> KResult<isize> {
    agent_ctl(cmd, attr, size, |_| unreachable!("no fork command is issued"))
}

/// The argument block follows the extensible-struct rules: whole `u64` words,
/// a minimum per command, zero beyond what the kernel knows, at most a page.
#[def_test(user, serial)]
fn agent_ctl_validates_the_argument_block() {
    const AUDIT: u64 = 6;
    // `AUDIT` into a small real buffer: a null buffer is EFAULT even at length
    // zero, which would hide the size checks this test is about.
    let out = TestUserArray::<u8, 64>::from_array([0u8; 64]).unwrap();
    let mut words = [0u64; 16];
    words[0] = out.as_user_ptr() as u64;
    words[1] = 64;
    let block = TestUserArray::<u64, 16>::from_array(words).unwrap();
    let ptr = block.as_user_ptr() as usize;

    // Unknown command: the syscall exists, the request does not.
    assert_eq!(agent_ctl_call(99, ptr, 16), Err(KError::InvalidInput));
    // Not a whole number of words.
    assert_eq!(agent_ctl_call(AUDIT, ptr, 12), Err(KError::InvalidInput));
    // Fewer fields than the command needs.
    assert_eq!(agent_ctl_call(AUDIT, ptr, 8), Err(KError::InvalidInput));
    // More than a page.
    assert_eq!(agent_ctl_call(AUDIT, ptr, 8192), Err(KError::ArgumentListTooLong));
    // A larger block whose unknown tail is zero is accepted.
    assert!(agent_ctl_call(AUDIT, ptr, 128).is_ok_and(|length| length >= 0));

    // A nonzero byte past the known fields is a request this kernel cannot
    // honour, so it is refused rather than ignored.
    words[12] = 1;
    let tainted = TestUserArray::<u64, 16>::from_array(words).unwrap();
    assert_eq!(
        agent_ctl_call(AUDIT, tainted.as_user_ptr() as usize, 128),
        Err(KError::ArgumentListTooLong)
    );
}

/// Only `agent_ctl` is assigned; every other number in the range reports
/// `ENOSYS` so a caller can probe for support.
#[def_test]
fn unassigned_private_numbers_are_unsupported() {
    for sysno in 245..=259 {
        assert_eq!(
            dispatch(sysno, [0; 3], |_| unreachable!("no fork command is issued")),
            Err(KError::Unsupported)
        );
    }
}
