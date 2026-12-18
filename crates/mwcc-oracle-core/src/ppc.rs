use crate::elf::Elf;
use anyhow::Result;

// (the words of the traces' models: mwcc-trace)
pub use mwcc_trace::ppc::{instruction_token, r1_offset, target_words};

pub fn function_words(data: &[u8], link: &str) -> Result<Option<Vec<u32>>> {
    let elf = Elf::parse(data)?;
    for symbol in elf.symbols()? {
        if symbol.name == link && symbol.kind == 2 && symbol.section < elf.sections.len() {
            return Ok(Some(elf.function_words(&symbol)?));
        }
    }
    Ok(None)
}

/// Function LINK's words and, by word index, the kind of the relocation on each relocated word (`R_PPC_*`).
pub fn function_words_relocated(
    data: &[u8],
    link: &str,
) -> Result<Option<(Vec<u32>, std::collections::BTreeMap<usize, u8>)>> {
    let elf = Elf::parse(data)?;
    for symbol in elf.symbols()? {
        if symbol.name == link && symbol.kind == 2 && symbol.section < elf.sections.len() {
            let words = elf.function_words(&symbol)?;
            let end = symbol.value + symbol.size;
            let relocated = elf
                .relocations()?
                .into_iter()
                .filter(|r| r.section == symbol.section && (symbol.value..end).contains(&r.offset))
                .map(|r| (((r.offset - symbol.value) / 4) as usize, r.kind))
                .collect();
            return Ok(Some((words, relocated)));
        }
    }
    Ok(None)
}
