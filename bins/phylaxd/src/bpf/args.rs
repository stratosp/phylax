//! Which argument of a kernel hook is which (threats T04, T08).
//!
//! The programs read a hook's arguments by position, and nothing checks that: Linux 7.4 put a
//! new first argument on the hooks that create files, after which the programs read the wrong
//! one and let every creation through, without an error. So the daemon looks up the argument
//! names of each hook in the running kernel's BTF, picks the program written for that layout,
//! and refuses to load a hook whose layout it does not know.

use super::btf::Btf;

/// The arguments the program for `hook` reads, as (position, kernel name).
fn read_by(hook: &str) -> Option<&'static [(usize, &'static str)]> {
    Some(match hook {
        "file_open" | "file_truncate" => &[(0, "file")],
        "file_permission" => &[(0, "file"), (1, "mask")],
        "inode_create" | "inode_mkdir" | "inode_mknod" | "inode_symlink" => {
            &[(0, "dir"), (1, "dentry")]
        }
        "inode_link" => &[(1, "dir"), (2, "new_dentry")],
        "inode_rename" => &[(1, "old_dentry"), (2, "new_dir"), (3, "new_dentry")],
        "inode_unlink" | "inode_rmdir" | "inode_setattr" | "inode_setxattr"
        | "inode_removexattr" | "inode_set_acl" | "inode_remove_acl" => &[(1, "dentry")],
        "path_truncate" => &[(0, "path")],
        "sb_mount" => &[(1, "path")],
        "move_mount" => &[(1, "to_path")],
        "task_alloc" | "task_free" => &[(0, "task")],
        "bprm_check_security" => &[(0, "bprm")],
        "bprm_committed_creds" => &[],
        "ptrace_access_check" => &[(0, "child"), (1, "mode")],
        _ => return None,
    })
}

/// Hooks with a second program, `<hook>_idmap`, for kernels that pass an `idmap` first.
const IDMAP_VARIANTS: [&str; 5] = [
    "inode_create",
    "inode_mkdir",
    "inode_mknod",
    "inode_symlink",
    "inode_link",
];

/// The name of the program in the object that fits `hook` on this kernel.
///
/// # Errors
/// One line saying that the kernel lacks the hook, or passes it arguments the programs do not
/// know.
pub fn program(kernel: &Btf, hook: &str) -> Result<String, String> {
    let wanted = read_by(hook).ok_or_else(|| format!("no argument list for {hook}"))?;
    let params = kernel
        .func_params(&format!("bpf_lsm_{hook}"))
        .map_err(|e| e.to_string())?;
    let shifted = IDMAP_VARIANTS.contains(&hook) && params.first().is_some_and(|p| p == "idmap");
    let shift = usize::from(shifted);
    for (position, name) in wanted {
        if params.get(position + shift).map(String::as_str) != Some(*name) {
            return Err(format!(
                "this kernel passes {hook} other arguments than Phylax knows; update Phylax"
            ));
        }
    }
    Ok(if shifted {
        format!("{hook}_idmap")
    } else {
        hook.to_owned()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bpf::btf::tests::function;
    use phylax_bpf_abi::hook;

    fn choose(hook: &str, params: &[&str]) -> Result<String, String> {
        program(&function(&format!("bpf_lsm_{hook}"), params), hook)
    }

    #[test]
    fn every_hook_says_what_it_reads() {
        for &(_, name, _) in hook::ALL {
            assert!(read_by(name).is_some(), "{name}");
        }
    }

    #[test]
    fn the_program_follows_the_kernels_arguments() {
        let old = ["dir", "dentry", "mode"];
        let new = ["idmap", "dir", "dentry", "mode"];
        assert_eq!(choose("inode_create", &old).unwrap(), "inode_create");
        assert_eq!(choose("inode_create", &new).unwrap(), "inode_create_idmap");
        let link = ["idmap", "old_dentry", "dir", "new_dentry"];
        assert_eq!(choose("inode_link", &link).unwrap(), "inode_link_idmap");
        // These had an idmap before and have one program.
        let attr = ["idmap", "dentry", "attr"];
        assert_eq!(choose("inode_setattr", &attr).unwrap(), "inode_setattr");
    }

    #[test]
    fn an_unknown_layout_is_refused_not_guessed() {
        // T04: reading the wrong argument lets writes through without any error.
        for params in [
            &["mount", "dir", "dentry"][..],
            &["idmap", "idmap", "dir", "dentry"],
            &["dentry", "dir"],
            &[],
        ] {
            let why = choose("inode_create", params).unwrap_err();
            assert!(why.contains("other arguments"), "{params:?}: {why}");
        }
        // A new first argument on a hook with no program for it.
        assert!(choose("inode_unlink", &["idmap", "dir", "dentry"]).is_err());
        assert!(program(&function("bpf_lsm_other", &[]), "inode_create").is_err());
    }
}
