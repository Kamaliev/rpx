use super::{CompiledRule, ConditionStatus, MatchExpression, RouteContext, Router, Sources};

impl Router {
    /// The caller must bind every corresponding listener to this interface in the kernel.
    pub fn set_bound_interface(&mut self, interface: Option<&str>) {
        self.context_interface = interface.map(Into::into);
    }

    pub fn admit(&self) -> Option<std::sync::RwLockReadGuard<'_, bool>> {
        let guard = self.admission.read().unwrap();
        if *guard { None } else { Some(guard) }
    }

    pub fn set_context_definitions(
        &mut self,
        groups: &[(String, Vec<String>)],
        services: &[(String, MatchExpression)],
        sources: &Sources,
    ) -> Result<(), String> {
        if groups.len() > 256 || services.len() > 256 {
            return Err("at most 256 device groups and services are supported".into());
        }
        let mut compiled_groups = std::collections::HashMap::<String, Vec<String>>::new();
        let mut members = 0;
        for (group, devices) in groups {
            members += devices.len();
            if group.is_empty() || group.len() > 128 || members > 4096 {
                return Err("invalid or oversized device group".into());
            }
            for device in devices {
                if device.is_empty() || device.len() > 256 {
                    return Err("invalid device group member".into());
                }
                let entry = compiled_groups
                    .entry(device.to_ascii_lowercase())
                    .or_default();
                if !entry.contains(group) {
                    entry.push(group.clone());
                }
            }
        }
        let mut compiled_services = Vec::new();
        let mut names = std::collections::HashSet::new();
        for (name, condition) in services {
            if name.is_empty() || name.len() > 128 || !names.insert(name) {
                return Err("service names must be unique and at most 128 bytes".into());
            }
            let condition = condition.compile()?;
            if condition.uses_service() {
                return Err("service definitions cannot reference services".into());
            }
            self.prepare_source_matchers(&condition, sources)?;
            self.needs_time |= condition.uses_time();
            compiled_services.push((name.clone(), condition));
        }
        self.context_groups = compiled_groups;
        self.context_services = compiled_services;
        Ok(())
    }

    pub(super) fn with_context<T>(
        &self,
        input: &RouteContext<'_>,
        apply: impl FnOnce(&RouteContext<'_>) -> T,
    ) -> T {
        let mut context = input.clone();
        context.interface = context.interface.or(self.context_interface.as_deref());
        if self.needs_time && context.utc_minute.is_none() {
            context.utc_minute = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|elapsed| ((elapsed.as_secs() / 60) % 1440) as u16);
        }
        if context.device_groups.is_empty() && !self.context_groups.is_empty() {
            let groups = context
                .device
                .and_then(|device| {
                    self.context_groups
                        .get(super::normalized_identifier(device).as_ref())
                })
                .or_else(|| {
                    context
                        .source_ip
                        .and_then(|ip| self.context_groups.get(&ip.to_canonical().to_string()))
                });
            if let Some(groups) = groups {
                context.device_groups = groups;
            }
        }
        if context.service.is_none() {
            context.service = self
                .context_services
                .iter()
                .find(|(_, condition)| {
                    condition.evaluate(self, &context, None) == ConditionStatus::Matched
                })
                .map(|(name, _)| name.as_str());
        }
        apply(&context)
    }
}

impl CompiledRule {
    fn uses_service(&self) -> bool {
        matches!(self, Self::Service(_))
            || matches!(self, Self::Logic(_, children) if children.iter().any(|child| child.rule.uses_service()))
    }
}
