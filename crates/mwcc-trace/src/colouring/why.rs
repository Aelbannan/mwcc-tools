//! Why a function's colouring differs from its target: whether any select order of the graph as traced gives the
//! target's colours, and if not, which nodes cannot get theirs and what they would need.
//!
//! Select colours each node, in the reverse of the simplification's push order, with the lowest colour of the mask
//! that no coloured neighbour holds; with none free it claims the highest non-volatile register not used yet. With
//! every target fixed, an order can be built greedily:
//!
//! * a node whose lowest free colour is already its target can be coloured at once: colouring it only blocks its
//!   colour for its neighbours, which never takes a target from them (an interfering pair with one target is a
//!   conflict anyway);
//! * claims add colours to the mask, which only makes more colours to block, so a claim waits until nothing else can
//!   be coloured, and is then made by a node targeting the next claimed register whose mask is all blocked.
//!
//! When neither is possible, no order exists: the graph itself must differ (an edge, a node, a coalescing). When the
//! greedy order colours everything, only the order is wrong, and the wrong nodes' requirements say which nodes
//! must be coloured before them (pushed after them).
use super::{floor, search::Problem};
use anyhow::{Context, Result};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize)]
pub struct Stuck {
    pub node: u32,
    pub target: i32,
    /// The colour the node would take if coloured now (none: it would claim, or wait for a claim).
    pub would_take: Option<i32>,
    /// Colours in the mask, below the target, that nothing blocks yet: for each, the uncoloured neighbours that
    /// target it (empty: no neighbour targets it, so no order blocks it).
    pub unblocked: BTreeMap<i32, Vec<u32>>,
    /// The node's target is a non-volatile register not claimed yet.
    pub waits_for_claim: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Requirement {
    pub node: u32,
    pub target: i32,
    pub ours: i32,
    /// For each colour below the target that must be blocked when the node is coloured, and that no neighbour
    /// coloured before it in our order blocks: the neighbours targeting that colour (one of them must come first).
    pub after_one_of: BTreeMap<i32, Vec<u32>>,
    /// Neighbours coloured before the node in our order that hold its target colour there: the node must be
    /// coloured before them (pushed after them: numbered above them, within one simplification pass).
    pub takers: Vec<u32>,
    /// Nodes of `takers` and `after_one_of` that numbering cannot put on the needed side: a taker pushed in a
    /// later simplification pass (coloured first whatever its number), or every holder of a colour pushed in an
    /// earlier one. A degree must change for those.
    pub across_passes: Vec<u32>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Why {
    /// Every node coloured to its target by some select order.
    pub feasible: bool,
    /// The select order found (the nodes coloured, in order).
    pub order: Vec<u32>,
    /// The registers claimed, in order.
    pub claims: Vec<u32>,
    /// Nodes without a target, held at our colour.
    pub assumed: Vec<u32>,
    /// Interfering nodes with one target.
    pub conflicts: Vec<(u32, u32)>,
    /// Coalesced nodes whose target differs from their root's (node, root; a root below 32 is a physical register):
    /// the coalescing itself must differ.
    pub coalesced_conflicts: Vec<(u32, u32)>,
    /// The verdict depends on nodes without a target held at our colour: a conflict or a stuck node involves one.
    /// Give them targets (`wants`) before trusting a GRAPH verdict.
    pub depends_on_assumed: Vec<u32>,
    /// A requirement crosses simplification passes, so numbering alone cannot give it.
    pub across_passes: bool,
    pub stuck: Vec<Stuck>,
    /// Nodes no order can colour, because a colour below their target has no neighbour targeting it.
    pub blocked: Vec<u32>,
    pub requirements: Vec<Requirement>,
}

fn neighbour_colour(problem: &Problem<'_>, colours: &BTreeMap<u32, i32>, n: u32) -> i32 {
    if n < 32 {
        return n as i32;
    }
    colours
        .get(&n)
        .copied()
        .unwrap_or_else(|| problem.round.nodes.get(&n).map_or(-1, |n| n.color))
}

fn taken(problem: &Problem<'_>, colours: &BTreeMap<u32, i32>, v: u32) -> Result<u32> {
    let mut taken = 0u32;
    for n in &problem
        .round
        .nodes
        .get(&v)
        .context("why: node missing")?
        .neighbors
    {
        let c = neighbour_colour(problem, colours, *n);
        if (0..32).contains(&c) {
            taken |= 1u32 << c;
        }
    }
    Ok(taken)
}

pub fn why(problem: &Problem<'_>) -> Result<Why> {
    let round = problem.round;
    let nodes: Vec<u32> = problem.base.replay.order.clone();
    let mut assumed = vec![];
    let mut target: BTreeMap<u32, i32> = BTreeMap::new();
    for v in &nodes {
        if let Some(t) = problem.targets.get(v) {
            target.insert(*v, *t);
        } else if let Some(c) = problem.base.replay.colour.get(v) {
            target.insert(*v, *c);
            assumed.push(*v);
        }
    }
    // A coalesced node is coloured with its root: its target must be the root's (or gives the root one). Wii/1.1
    // detour traces only: `Round::coalesced` comes from their `mw.pool coal=`.
    let mut coalesced_conflicts = vec![];
    let mut propagated: BTreeMap<u32, i32> = BTreeMap::new();
    for v in round.coalesced.keys() {
        let Some(t) = problem.targets.get(v) else {
            continue;
        };
        let mut root = *v;
        let mut guard = 0;
        while let Some(p) = round.coalesced.get(&root) {
            if *p == root || guard > round.coalesced.len() {
                break;
            }
            root = *p;
            guard += 1;
        }
        if root < 32 {
            if root as i32 != *t {
                coalesced_conflicts.push((*v, root));
            }
        } else if let Some(rt) = problem.targets.get(&root) {
            if rt != t {
                coalesced_conflicts.push((*v, root));
            }
        } else if let Some(pt) = propagated.get(&root) {
            if pt != t {
                coalesced_conflicts.push((*v, root));
            }
        } else if let Some(rt) = target.get_mut(&root) {
            *rt = *t;
            if let Some(i) = assumed.iter().position(|a| *a == root) {
                assumed.remove(i);
            }
            propagated.insert(root, *t);
        }
    }
    let mut conflicts = vec![];
    for (v, t) in &target {
        for n in &round.nodes[v].neighbors {
            if (*n < 32 && *n as i32 == *t) || (*n > *v && target.get(n) == Some(t)) {
                conflicts.push((*v, *n));
            }
        }
    }
    let floor = floor(problem.class);
    let mut used = problem.used.clone();
    let mut mask = round.mask.unwrap_or(0);
    let mut colours: BTreeMap<u32, i32> = BTreeMap::new();
    let mut remaining: Vec<u32> = nodes
        .iter()
        .copied()
        .filter(|v| target.contains_key(v))
        .collect();
    let mut order = vec![];
    let mut claims = vec![];
    let mut claimed_at: BTreeMap<u32, usize> = BTreeMap::new();
    loop {
        let mut progress = false;
        let mut i = 0;
        while i < remaining.len() {
            let v = remaining[i];
            let free = mask & !taken(problem, &colours, v)?;
            if free != 0 && free.trailing_zeros() as i32 == target[&v] {
                colours.insert(v, target[&v]);
                order.push(v);
                remaining.remove(i);
                progress = true;
            } else {
                i += 1;
            }
        }
        if remaining.is_empty() || progress {
            if remaining.is_empty() {
                break;
            }
            continue;
        }
        let Some(claim) = (floor..32).rev().find(|c| !used.contains(c)) else {
            break;
        };
        let mut claimer = None;
        for (i, v) in remaining.iter().enumerate() {
            if target[v] == claim as i32 && mask & !taken(problem, &colours, *v)? == 0 {
                claimer = Some(i);
                break;
            }
        }
        let Some(i) = claimer else {
            break;
        };
        let v = remaining.remove(i);
        used.insert(claim);
        claims.push(claim);
        claimed_at.insert(claim, order.len());
        mask |= 1u32 << claim;
        colours.insert(v, claim as i32);
        order.push(v);
    }
    let mut stuck = vec![];
    let mut blocked = vec![];
    let next_claim = (floor..32).rev().find(|c| !used.contains(c));
    for v in &remaining {
        let t = target[v];
        let taken = taken(problem, &colours, *v)?;
        let free = mask & !taken;
        let would_take = (free != 0).then(|| free.trailing_zeros() as i32);
        let waits_for_claim = (floor as i32..32).contains(&t) && mask & (1u32 << t) == 0;
        let mut unblocked = BTreeMap::new();
        for c in 0..t.min(32) {
            if free & (1u32 << c) == 0 {
                continue;
            }
            let holders: Vec<u32> = round.nodes[v]
                .neighbors
                .iter()
                .copied()
                .filter(|n| *n >= 32 && target.get(n) == Some(&c) && !colours.contains_key(n))
                .collect();
            unblocked.insert(c, holders);
        }
        // A claimer must also have every claimed colour above its target blocked.
        if waits_for_claim && next_claim == Some(t as u32) {
            for c in (t + 1)..32 {
                if free & (1u32 << c) == 0 {
                    continue;
                }
                let holders: Vec<u32> = round.nodes[v]
                    .neighbors
                    .iter()
                    .copied()
                    .filter(|n| *n >= 32 && target.get(n) == Some(&c) && !colours.contains_key(n))
                    .collect();
                unblocked.insert(c, holders);
            }
        }
        if unblocked.values().any(Vec::is_empty) {
            blocked.push(*v);
        }
        stuck.push(Stuck {
            node: *v,
            target: t,
            would_take,
            unblocked,
            waits_for_claim,
        });
    }
    let mut depends_on_assumed: Vec<u32> = vec![];
    for (a, b) in &conflicts {
        for v in [a, b] {
            if assumed.contains(v) && !depends_on_assumed.contains(v) {
                depends_on_assumed.push(*v);
            }
        }
    }
    for v in &remaining {
        if assumed.contains(v) && !depends_on_assumed.contains(v) {
            depends_on_assumed.push(*v);
        }
        for n in &round.nodes[v].neighbors {
            if assumed.contains(n) && !depends_on_assumed.contains(n) {
                depends_on_assumed.push(*n);
            }
        }
    }
    let feasible = remaining.is_empty() && coalesced_conflicts.is_empty();
    // The simplification pass that pushed a node (None for a spill candidate, whose place is by cost).
    let pass_of = |v: u32| {
        let push = problem.base.replay.pushes.get(&v)?;
        if push["why"] == "spill candidate" {
            return None;
        }
        push["pass"].as_u64()
    };
    let mut requirements = vec![];
    if feasible {
        let position: BTreeMap<u32, usize> =
            order.iter().enumerate().map(|(i, v)| (*v, i)).collect();
        let ours: BTreeMap<u32, usize> = problem
            .base
            .replay
            .order
            .iter()
            .enumerate()
            .map(|(i, v)| (*v, i))
            .collect();
        // The wrong nodes, and roots given a coalesced node's target that differs from their colour.
        let mut subjects = problem.base.wrong.clone();
        for (root, t) in &propagated {
            if problem.base.replay.colour.get(root) != Some(t) && !subjects.contains(root) {
                subjects.push(*root);
            }
        }
        for v in &subjects {
            let (Some(t), Some(at)) = (target.get(v), position.get(v)) else {
                continue;
            };
            let mut after_one_of = BTreeMap::new();
            // The volatile colours are held by the many short temporaries around calls in any order; the
            // non-volatile ones are what a renumbering changes.
            for c in floor as i32..*t {
                // Only colours in the mask when the node is coloured need blocking: a non-volatile one claimed
                // after the node is not.
                let in_mask = round.mask.unwrap_or(0) & (1u32 << c) != 0
                    || claimed_at.get(&(c as u32)).is_some_and(|first| first < at);
                if !in_mask {
                    continue;
                }
                let holders: Vec<u32> = round.nodes[v]
                    .neighbors
                    .iter()
                    .copied()
                    .filter(|n| *n >= 32 && target.get(n) == Some(&c))
                    .collect();
                if holders.is_empty() {
                    continue;
                }
                let before_in_ours = holders
                    .iter()
                    .any(|n| ours.get(n).zip(ours.get(v)).is_some_and(|(a, b)| a < b));
                if !before_in_ours {
                    after_one_of.insert(c, holders);
                }
            }
            let takers: Vec<u32> = round.nodes[v]
                .neighbors
                .iter()
                .copied()
                .filter(|n| {
                    *n >= 32
                        && problem.base.replay.colour.get(n) == Some(t)
                        && ours.get(n).zip(ours.get(v)).is_some_and(|(a, b)| a < b)
                })
                .collect();
            let mut across = vec![];
            if let Some(pv) = pass_of(*v) {
                across.extend(
                    takers
                        .iter()
                        .copied()
                        .filter(|n| pass_of(*n).is_some_and(|pn| pn > pv)),
                );
                for holders in after_one_of.values() {
                    if holders
                        .iter()
                        .all(|n| pass_of(*n).is_some_and(|pn| pn < pv))
                    {
                        across.extend(holders.iter().copied());
                    }
                }
            }
            requirements.push(Requirement {
                node: *v,
                target: *t,
                ours: problem.base.replay.colour.get(v).copied().unwrap_or(-1),
                after_one_of,
                takers,
                across_passes: across,
            });
        }
    }
    let across_passes = requirements.iter().any(|r| !r.across_passes.is_empty());
    Ok(Why {
        feasible,
        coalesced_conflicts,
        depends_on_assumed,
        across_passes,
        order,
        claims,
        assumed,
        conflicts,
        stuck,
        blocked,
        requirements,
    })
}
