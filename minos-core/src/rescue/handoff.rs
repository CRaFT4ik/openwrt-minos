//! Both writers stay locked until the last verification and nft deletion.
//! Only the switching adapter can construct a live Replacement.
use super::*;
use crate::transaction::Replacement;

struct Lease(Box<dyn Exclusion + Send>);
impl Exclusion for Lease {
    fn check(&self) -> Result<()> {
        self.0.check()
    }
}

pub(crate) struct Held {
    guard: Guard,
    owner: Owner,
    lease: Lease,
}

impl Guard {
    // A prior release burns its RPDB claims. The nft transaction may
    // have died before commit, so require either absence or the original
    // nonce and handles. Never adopt a rule merely because it looks right.
    pub(super) fn reenter(&mut self, lease: &impl Exclusion) -> Result<()> {
        if let Some(mut owner) = self.record.load::<Owner>()? {
            self.check(lease, Some(&owner))?;
            if owner.released {
                let live = self.inspect(lease, Some(&owner))?;
                require(live.routes == [false; 2])?;
                owner.claimed = [false; 2];
                owner.released = false;
                self.record.save(&owner)?;
            }
        }
        self.install(lease)
    }

    // The first consumer is the isolated lab harness.
    #[cfg(test)]
    pub(crate) fn hold(mut self, lease: impl Exclusion + Send + 'static) -> Result<Held> {
        self.reenter(&lease)?;
        let owner = self
            .record
            .load_inner::<Owner>(false)?
            .ok_or_else(invalid)?;
        self.check(&lease, Some(&owner))?;
        require(!owner.released && owner.claimed == [true; 2] && owner.handles.is_some())?;
        Ok(Held {
            guard: self,
            owner,
            lease: Lease(Box::new(lease)),
        })
    }
}

impl Held {
    fn expected(&self, present: [bool; 2]) -> Result<()> {
        let live = self.guard.inspect(&self.lease, Some(&self.owner))?;
        require(live.handles == self.owner.handles && live.routes == present)
    }
    pub(crate) fn check(&self) -> Result<()> {
        self.expected([true; 2])
    }

    // Only on a writer-held fresh inventory. The ordinary classifier,
    // lifetime checks and full original Minos ownership remain mandatory.
    pub(crate) fn project(&self, inv: &mut rpdb::Inventory) -> Result<()> {
        self.guard.check(&self.lease, Some(&self.owner))?;
        require(!self.owner.released && routes(inv)? == [true; 2])?;
        let reserved = FAMILIES.map(barrier);
        inv.rules.retain(|r| !reserved.contains(r));
        Ok(())
    }

    // The publisher must validate and consume the same nft snapshot.
    // table_objects rejects every extra chain, rule or other owned object.
    pub(crate) fn chain<'a>(&self, objects: &'a [Value]) -> Result<&'a Value> {
        self.guard.check(&self.lease, Some(&self.owner))?;
        require(
            self.owner.handles.is_some()
                && table_objects(objects, Some(&self.owner))? == self.owner.handles,
        )?;
        objects
            .iter()
            .find(|o| o["chain"]["family"] == "inet" && o["chain"]["table"] == TABLE)
            .ok_or_else(invalid)
    }
    pub(crate) fn release(mut self, mut proof: Replacement<'_>) -> Result<()> {
        let result = self.transfer(&mut proof);
        if result.is_err() {
            // A partial transition never counts as success. Best effort
            // under both locks, including a lost nft acknowledgement.
            if self.guard.check(&self.lease, Some(&self.owner)).is_ok() {
                let _ = self.guard.reenter(&self.lease);
            }
        }
        result
    }

    fn transfer(&mut self, proof: &mut Replacement<'_>) -> Result<()> {
        let mut present = [true; 2];
        for (i, family) in FAMILIES.into_iter().enumerate() {
            self.expected(present)?;
            proof.check(None)?;
            self.guard
                .writer
                .rescue_rule(family, false)
                .map_err(|_| invalid())?;
            present[i] = false;
            #[cfg(test)]
            if i == 0
                && std::env::var("MINOS_RECOVERY").as_deref() == Ok("factory-partial")
                && proof.disarmed()
            {
                eprintln!("\ncut-partial");
                unsafe {
                    libc::raise(libc::SIGKILL);
                }
                panic!();
            }
        }
        // No rescue projection remains during final replacement proof.
        // Persist watcher withdrawal before committing the atomic deletion.
        // The namespace stays fenced by nft even if the writer dies here.
        self.expected(present)?;
        self.owner.released = true;
        self.guard.record.save(&self.owner)?;
        proof.check(Some(self))?;
        self.expected(present)?;
        proof.check(None)?;
        let handle = self.owner.handles.ok_or_else(invalid)?[0];
        self.guard.nft(
            &["-n", "-f", "-"],
            Some(&format!("delete table inet handle {handle}\n")),
        )?;
        let live = self.guard.inspect(&self.lease, Some(&self.owner))?;
        require(live.handles.is_none() && live.routes == present)?;
        proof.check(None)
    }
}
