use super::*;
use std::os::windows::io::{FromRawHandle, OwnedHandle};

fn group_buffer(groups: &[(Vec<u8>, u32)]) -> Vec<u8> {
    let offset = std::mem::offset_of!(TOKEN_GROUPS, Groups);
    let stride = std::mem::size_of::<SID_AND_ATTRIBUTES>();
    let mut sid_offset = offset + groups.len() * stride;
    let mut buffer = vec![0u8; sid_offset + groups.iter().map(|(sid, _)| sid.len()).sum::<usize>()];
    unsafe { std::ptr::write_unaligned(buffer.as_mut_ptr().cast::<u32>(), groups.len() as u32) };
    for (index, (sid, attributes)) in groups.iter().enumerate() {
        buffer[sid_offset..sid_offset + sid.len()].copy_from_slice(sid);
        let entry = SID_AND_ATTRIBUTES {
            Sid: unsafe { buffer.as_mut_ptr().add(sid_offset).cast() },
            Attributes: *attributes,
        };
        unsafe {
            std::ptr::write_unaligned(
                buffer
                    .as_mut_ptr()
                    .add(offset + index * stride)
                    .cast::<SID_AND_ATTRIBUTES>(),
                entry,
            );
        }
        sid_offset += sid.len();
    }
    buffer
}

fn collect_groups(buffer: &[u8]) -> Result<Vec<(Vec<u8>, u32)>> {
    let mut groups = Vec::new();
    visit_token_groups(buffer, |sid, attributes| {
        groups.push((sid.to_vec(), attributes))
    })?;
    Ok(groups)
}

#[test]
fn preserves_duplicate_order_and_attributes() -> Result<()> {
    let expected = [0x4, 0x10, SE_GROUP_LOGON_ID]
        .into_iter()
        .map(|attributes| (unsafe { world_sid().expect("world SID") }, attributes))
        .collect::<Vec<_>>();
    let actual = {
        let buffer = group_buffer(&expected);
        collect_groups(&buffer)?
    };
    assert_eq!(actual, expected);
    Ok(())
}

#[test]
fn rejects_truncated_group_layout() {
    let offset = std::mem::offset_of!(TOKEN_GROUPS, Groups);
    for length in 0..offset {
        assert!(collect_groups(&vec![0u8; length]).is_err());
    }
    let mut buffer = group_buffer(&[]);
    assert_eq!(collect_groups(&buffer).unwrap(), Vec::new());
    unsafe { std::ptr::write_unaligned(buffer.as_mut_ptr().cast::<u32>(), u32::MAX) };
    assert!(collect_groups(&buffer).is_err());
    let mut buffer = group_buffer(&[(unsafe { world_sid().expect("world SID") }, 4)]);
    buffer.truncate(offset + std::mem::size_of::<SID_AND_ATTRIBUTES>() - 1);
    assert!(collect_groups(&buffer).is_err());
}

#[test]
fn rejects_malformed_and_out_of_buffer_sids() {
    let mut buffer = group_buffer(&[(unsafe { world_sid().expect("world SID") }, 4)]);
    let offset = std::mem::offset_of!(TOKEN_GROUPS, Groups);
    let entry = unsafe {
        std::ptr::read_unaligned(buffer.as_ptr().add(offset).cast::<SID_AND_ATTRIBUTES>())
    };
    let sid_offset = (entry.Sid as usize) - (buffer.as_ptr() as usize);
    buffer[sid_offset] = 2;
    assert!(collect_groups(&buffer).is_err());
    buffer[sid_offset] = 1;
    for subauthorities in [15, 16, 255] {
        buffer[sid_offset + 1] = subauthorities;
        assert!(collect_groups(&buffer).is_err());
    }
    buffer[sid_offset + 1] = 1;
    let base = buffer.as_mut_ptr();
    for sid in [
        std::ptr::null_mut(),
        base.wrapping_sub(1).cast(),
        base.wrapping_add(buffer.len()).cast(),
        base.wrapping_add(buffer.len() - 1).cast(),
        base.wrapping_add(buffer.len() - 7).cast(),
    ] {
        unsafe {
            std::ptr::write_unaligned(
                buffer.as_mut_ptr().add(offset).cast::<SID_AND_ATTRIBUTES>(),
                SID_AND_ATTRIBUTES {
                    Sid: sid,
                    Attributes: 4,
                },
            );
        }
        assert!(collect_groups(&buffer).is_err());
    }
}

#[test]
fn rejects_sid_headers_shorter_than_eight_bytes() {
    let mut buffer = group_buffer(&[(vec![1, 0, 0, 0, 0, 0, 0, 5], 4)]);
    let sid_end = buffer.len();
    buffer.truncate(sid_end - 1);
    assert!(collect_groups(&buffer).is_err());
}

#[test]
fn accepts_maximum_length_sid() -> Result<()> {
    let mut sid = vec![0u8; 68];
    sid[0] = 1;
    sid[1] = 15;
    sid[7] = 5;
    let expected = vec![(sid, SE_GROUP_LOGON_ID)];
    let buffer = group_buffer(&expected);
    assert_eq!(collect_groups(&buffer)?, expected);
    Ok(())
}

#[test]
fn queries_current_token_with_a_caller_size_limit() -> Result<()> {
    let raw = unsafe { get_current_token_for_restriction()? };
    let _token = unsafe { OwnedHandle::from_raw_handle(raw as _) };
    assert!(unsafe { query_token_groups(raw, 0) }.is_err());
    let buffer = unsafe { query_token_groups(raw, u32::MAX) }?;
    let groups = collect_groups(&buffer)?;
    if let Some((logon, _)) = groups
        .iter()
        .find(|(_, attributes)| attributes & SE_GROUP_LOGON_ID == SE_GROUP_LOGON_ID)
    {
        assert_eq!(unsafe { get_logon_sid_bytes(raw) }?, *logon);
    }
    Ok(())
}
