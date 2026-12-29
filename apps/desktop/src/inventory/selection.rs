use rustyclear_domain::ApplicationId;
use std::collections::HashSet;

#[derive(Default)]
pub(crate) struct Selection {
    pub selected: HashSet<ApplicationId>,
    pub focused: Option<ApplicationId>,
    pub inspector: Option<ApplicationId>,
    anchor: Option<ApplicationId>,
}

impl Selection {
    pub fn retain(&mut self, visible: &[ApplicationId]) {
        let allowed: HashSet<_> = visible.iter().copied().collect();
        self.selected.retain(|id| allowed.contains(id));
        if self.focused.is_some_and(|id| !allowed.contains(&id)) {
            self.focused = None;
        }
        if self.anchor.is_some_and(|id| !allowed.contains(&id)) {
            self.anchor = None;
        }
        if self.inspector.is_some_and(|id| !allowed.contains(&id)) {
            self.inspector = None;
        }
    }

    pub fn click(&mut self, id: ApplicationId, visible: &[ApplicationId], ctrl: bool, shift: bool) {
        self.focused = Some(id);
        if shift {
            let start = self
                .anchor
                .and_then(|anchor| visible.iter().position(|row| *row == anchor));
            let end = visible.iter().position(|row| *row == id);
            if let (Some(a), Some(b)) = (start, end) {
                if !ctrl {
                    self.selected.clear();
                }
                self.selected
                    .extend(visible[a.min(b)..=a.max(b)].iter().copied());
                return;
            }
        }
        self.anchor = Some(id);
        if ctrl {
            self.toggle(id);
        } else {
            self.selected.clear();
            self.selected.insert(id);
        }
    }

    pub fn toggle(&mut self, id: ApplicationId) {
        self.focused = Some(id);
        self.anchor = Some(id);
        if !self.selected.remove(&id) {
            self.selected.insert(id);
        }
    }

    pub fn focus_step(
        &mut self,
        visible: &[ApplicationId],
        down: bool,
        extend: bool,
    ) -> Option<usize> {
        if visible.is_empty() {
            return None;
        }
        let current = self
            .focused
            .and_then(|id| visible.iter().position(|row| *row == id));
        let index = match current {
            Some(ix) if down => (ix + 1).min(visible.len() - 1),
            Some(ix) => ix.saturating_sub(1),
            None if down => 0,
            None => visible.len() - 1,
        };
        let id = visible[index];
        if extend {
            if self.anchor.is_none() {
                self.anchor = current.map(|ix| visible[ix]).or(Some(id));
            }
            self.click(id, visible, false, true);
        } else {
            self.focused = Some(id);
            self.anchor = Some(id);
        }
        Some(index)
    }

    pub fn clear(&mut self) {
        self.selected.clear();
        self.anchor = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selection_is_identity_based_and_hidden_rows_are_removed() {
        let [a, b, c] = [
            ApplicationId::new(),
            ApplicationId::new(),
            ApplicationId::new(),
        ];
        let mut selection = Selection::default();
        selection.click(a, &[a, b, c], false, false);
        selection.click(c, &[a, b, c], false, true);
        assert_eq!(selection.selected.len(), 3);
        selection.retain(&[c, a]);
        assert_eq!(selection.selected, HashSet::from([a, c]));
        assert!(!selection.selected.contains(&b));
    }
}
