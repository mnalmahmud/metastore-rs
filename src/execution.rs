//! Run one object's effects in dependency order. A refused effect leaves
//! independent properties alone and is reported with whatever it blocks.
#![forbid(unsafe_code)]
use crate::{
    Result,
    effect::Effect,
    permissions::Access,
    plan::{Identities, Standing},
    report::{Component, Problem, Unsupported},
};

type Cause = Box<dyn std::error::Error>;

/// What happened to an object, including properties that were not changed.
pub struct Execution {
    pub ids: Identities,
    pub problems: Vec<Problem>,
    /// Changes that only the attempt showed to be unavailable here.
    pub unsupported: Vec<(Effect, String)>,
}
impl Execution {
    /// Apply ordered effects. A lost binding or cancellation stops the
    /// object. After a refused identity, `replan` supplies the permissions
    /// that remain safe under the identities the object really has.
    pub fn run(
        &mut self,
        ops: Vec<Effect>,
        mut validate: impl FnMut() -> Result<()>,
        mut apply: impl FnMut(&Effect) -> Result<()>,
        mut replan: impl FnMut(Identities) -> Result<Access>,
    ) -> Result<()> {
        let planned = self.ids;
        let mut settled = false;
        let mut unavailable: Vec<Effect> = vec![];
        let mut queue = std::collections::VecDeque::from(ops);
        loop {
            // Replan even when no permission change was planned. A matching
            // mode can still be too open for the group that remains.
            let identity = matches!(queue.front(), Some(Effect::Owner(_) | Effect::Group(_)));
            if !settled && !identity && self.ids != planned {
                settled = true;
                queue.retain(|e| !e.permissions());
                match replan(self.ids) {
                    Ok(access) => {
                        self.problems.extend(access.withheld);
                        for effect in access.effects.into_iter().rev() {
                            queue.push_front(effect);
                        }
                        // Attributes still go before a mode that forbids writing.
                        queue.make_contiguous().sort_by_key(Effect::rank);
                    }
                    Err(err) => self.problems.push(Problem::new(Component::Perms, err)),
                }
            }
            let Some(op) = queue.pop_front() else {
                return Ok(());
            };
            let blocked = if let Some(prior) = unavailable.iter().find(|p| op.requires(p)) {
                Some(prior.component().label())
            } else if op.installs_capabilities() {
                self.ids.refused()
            } else {
                None
            };
            if let Effect::Flags(before, after) = op
                && matches!(blocked, Some("project"))
            {
                let inherit = crate::flags::PROJECT_INHERIT;
                let reason = "project_inherit not changed, it depends on the project";
                self.problems.push(Problem::new(Component::Flags, reason));
                if after & !inherit != before {
                    queue.push_front(Effect::Flags(before, after & !inherit));
                }
                continue;
            }
            if let Some(prior) = blocked {
                // One reason is enough for each part.
                if prior != op.component().label() {
                    let reason = format!("depends on the {prior}, which was not changed");
                    self.problems.push(Problem::new(op.component(), reason));
                }
                unavailable.push(op);
                continue;
            }
            crate::signals::Interrupts::check()?;
            validate()?;
            if let Err(err) = apply(&op) {
                if let Some(missing) = err.downcast_ref::<Unsupported>() {
                    let reason = missing.to_string();
                    self.unsupported.push((op, reason));
                    continue;
                }
                self.problems
                    .push(Problem::refused(op.component(), err.as_ref()));
                match op {
                    Effect::Owner(_) => self.ids.owner = Standing::Refused,
                    Effect::Group(_) => self.ids.group = Standing::Refused,
                    _ => unavailable.push(op),
                }
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{primary}, protection cleanup failed: {secondary}")]
pub struct CombinedFailure {
    #[source]
    pub primary: Cause,
    pub secondary: Cause,
}

// Preserve both causes even if verification or protection cleanup also fails.
pub fn finish<T>(update: Result<T>, check: Result<()>) -> Result<T> {
    match (update, check) {
        (Err(primary), Err(secondary)) => Err(Box::new(CombinedFailure { primary, secondary })),
        (result, Ok(())) => result,
        (Ok(_), Err(secondary)) => Err(secondary),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::Time;
    const SETTLED: Identities = Identities {
        owner: Standing::Established,
        group: Standing::Established,
    };
    fn unrelated() -> Effect {
        Effect::Flags(0, 0)
    }
    fn run(
        ops: Vec<Effect>,
        apply: impl FnMut(&Effect) -> Result<()>,
        access: impl FnMut(Identities) -> Result<Access>,
    ) -> Vec<Component> {
        let mut run = Execution {
            ids: SETTLED,
            problems: vec![],
            unsupported: vec![],
        };
        run.run(ops, || Ok(()), apply, access).unwrap();
        run.problems.iter().map(|p| p.component).collect()
    }
    #[test]
    fn refused_identity_replaces_the_planned_policy() {
        let ops = vec![
            Effect::Group(1),
            Effect::Owner(1),
            Effect::Acl(crate::permissions::ACCESS, None),
            Effect::Mode(0o4640),
            unrelated(),
        ];
        let mut applied = vec![];
        let problems = run(
            ops,
            |op| match op {
                Effect::Group(_) => Err("denied".into()),
                Effect::Acl(..) | Effect::Mode(0o4640) => panic!("policy was not replanned"),
                _ => {
                    applied.push(op.component());
                    Ok(())
                }
            },
            |ids| {
                assert_eq!(ids.group, Standing::Refused);
                assert_eq!(ids.owner, Standing::Established);
                Ok(Access {
                    effects: vec![Effect::Mode(0o600)],
                    withheld: vec![Problem::new(Component::Perms, "group")],
                })
            },
        );
        assert_eq!(problems, [Component::Group, Component::Perms]);
        assert_eq!(
            applied,
            [Component::Owner, Component::Perms, Component::Flags]
        );
    }
    #[test]
    fn a_replanned_mode_stays_after_attributes() {
        let time = Time {
            seconds: 0,
            nanoseconds: 0,
        };
        // Clearing protection comes first, and setting flags stays last.
        let ops = vec![
            Effect::Flags(3, 2),
            Effect::Owner(1),
            Effect::Time(time, time),
            Effect::Flags(2, 4),
        ];
        let mut applied = vec![];
        run(
            ops,
            |op| {
                applied.push(match op {
                    Effect::Owner(_) => return Err("denied".into()),
                    Effect::Flags(before, _) => *before,
                    op => op.rank().into(),
                });
                Ok(())
            },
            |_| {
                let mut effects = vec![Effect::Mode(0o444)];
                effects.insert(0, Effect::Special(0));
                Ok(Access {
                    effects,
                    withheld: vec![],
                })
            },
        );
        let rank = |e: Effect| u32::from(e.rank());
        let (mode, special) = (rank(Effect::Mode(0)), rank(Effect::Special(0)));
        assert_eq!(
            applied,
            [3, mode, special, rank(Effect::Time(time, time)), 2]
        );
    }
    #[test]
    fn failed_access_acl_blocks_mode_but_not_time() {
        let ops = vec![
            Effect::Acl(crate::permissions::ACCESS, None),
            Effect::Mode(0o600),
            unrelated(),
        ];
        let problems = run(
            ops,
            |op| match op {
                Effect::Acl(..) => Err("denied".into()),
                Effect::Mode(_) => panic!("access mask must remain unchanged"),
                _ => Ok(()),
            },
            |_| panic!("identities are unchanged"),
        );
        assert_eq!(problems, [Component::Perms]);
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn refused_project_holds_back_only_its_inheritance() {
        use crate::flags::PROJECT_INHERIT;
        const OTHER: u32 = 1;
        for (wanted, expected) in [
            (OTHER | PROJECT_INHERIT, Some(OTHER)),
            (PROJECT_INHERIT, None),
        ] {
            let mut written = None;
            let problems = run(
                vec![Effect::Project(0, 7), Effect::Flags(0, wanted)],
                |op| match op {
                    Effect::Flags(_, after) => {
                        written = Some(*after);
                        Ok(())
                    }
                    _ => Err("denied".into()),
                },
                |_| panic!("identities are unchanged"),
            );
            assert_eq!(problems, [Component::Project, Component::Flags]);
            assert_eq!(written, expected);
        }
    }
    #[test]
    fn lost_binding_or_interruption_stops_the_object() {
        for kind in [std::io::ErrorKind::Interrupted, std::io::ErrorKind::Other] {
            let mut run = Execution {
                ids: SETTLED,
                problems: vec![],
                unsupported: vec![],
            };
            let result = run.run(
                vec![Effect::Mode(0o600), unrelated()],
                || Err(std::io::Error::from(kind).into()),
                |_| panic!("stale binding"),
                |_| panic!("identities are unchanged"),
            );
            let err = finish(result, Err("cleanup".into())).unwrap_err();
            let combined = err.downcast_ref::<CombinedFailure>().unwrap();
            assert_eq!(combined.secondary.to_string(), "cleanup");
            let source = combined.primary.downcast_ref::<std::io::Error>().unwrap();
            assert_eq!(source.kind(), kind);
        }
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn privilege_and_flag_dependencies() {
        use crate::flags::PROJECT_INHERIT;
        let clear = Effect::Flags(1, 0);
        assert!(Effect::Mode(0).requires(&clear));
        let project = Effect::Project(1, 2);
        assert!(Effect::Flags(0, PROJECT_INHERIT).requires(&project));
        assert!(!Effect::Flags(0, 1).requires(&project));
        let problems = run(
            vec![Effect::Owner(2), Effect::Capabilities(Some(vec![]))],
            |op| match op {
                Effect::Owner(_) => Err("denied".into()),
                _ => panic!("capabilities need the recorded owner"),
            },
            |_| {
                Ok(Access {
                    effects: vec![],
                    withheld: vec![],
                })
            },
        );
        assert_eq!(problems, [Component::Owner, Component::Caps]);
    }
}
