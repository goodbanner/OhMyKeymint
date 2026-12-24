// Copyright 2026 The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use anyhow::{anyhow, Result};
use std::fmt::Display;

/// A property watcher, which can wait for a property to change to a new value.
pub struct PropertyWatcher {
    name: String,
}

impl PropertyWatcher {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Read the current value of the property. Missing properties are an
    /// error; the caller decides whether that is fatal.
    pub fn read(&self) -> Result<String> {
        rsproperties::system_properties()
            .and_then(|props| props.get(self.name.as_str()))
            .map_err(|error| {
                anyhow!("failed to read property '{}': {}", self.name, error)
            })
    }

    /// Read the current value of the property, treating ordinary absence as
    /// a failure only when the property service itself misbehaves.
    pub fn try_read(&self) -> Result<Option<String>> {
        rsproperties::system_properties()
            .and_then(|props| props.get(self.name.as_str()))
            .map(|value| Some(value))
            .or_else(|error| match error {
                rsproperties::Error::NotFound(_) => Ok(None),
                other => Err(anyhow!(
                    "failed to read property '{}': {}",
                    self.name,
                    other
                )),
            })
    }

    /// Wait for the property to change from old_value to a new value.
    pub fn wait(&self, old_value: Option<&str>) -> Result<()> {
        let system_props = rsproperties::system_properties()
            .map_err(|error| anyhow!("failed to open the property service: {}", error))?;
        let index = system_props
            .find(&self.name)
            .map_err(|error| anyhow!("failed to look up property '{}': {}", self.name, error))?
            .ok_or_else(|| anyhow!("Property '{}' not found", self.name))?;
        let serial = system_props
            .serial(index)
            .ok_or_else(|| anyhow!("Failed to read property '{}' serial", self.name))?;
        if let Some(old_value) = old_value {
            let current = self.read()?;
            if current != old_value {
                return Ok(());
            }
        }
        loop {
            let new_serial = system_props
                .serial(index)
                .ok_or_else(|| anyhow!("Failed to read property '{}' serial", self.name))?;
            if new_serial != serial {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        Ok(())
    }
}

impl Display for PropertyWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PropertyWatcher({})", self.name)
    }
}
