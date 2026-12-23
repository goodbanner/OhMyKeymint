use anyhow::{anyhow, Context, Ok, Result};

pub struct PropertyWatcher {
    name: String,
}

impl PropertyWatcher {
    pub fn new(name: &str) -> anyhow::Result<Self> {
        Ok(Self { name: name.to_string() })
    }

    pub fn read(&self) -> Result<String> {
        rsproperties::system_properties()
            .and_then(|props| props.get(self.name.as_str()))
            .context(anyhow!("Property '{}' not found", self.name))
    }

    /// Reads the current value, representing a property that is not published
    /// yet as `None` instead of an error. Early-boot callers use this to wait
    /// for a property service without treating ordinary absence as a failure.
    pub fn try_read(&self) -> Result<Option<String>> {
        match rsproperties::system_properties()
            .and_then(|props| props.get(self.name.as_str()))
        {
            Ok(value) => Ok(Some(value)),
            Err(rsproperties::Error::NotFound(_)) => Ok(None),
            Err(error) => {
                Err(error).with_context(|| format!("failed to read property '{}'", self.name))
            }
        }
    }

    pub fn read_and_parse<T, F>(&self, mut f: F) -> Result<T>
    where
        F: FnMut(&str) -> Result<T>,
    {
        self.read().and_then(|value| f(value.as_str()))
    }

    pub fn wait(&self, old_value: Option<&str>) -> Result<()> {
        let system_props = rsproperties::system_properties()?;
        let index = system_props
            .find(&self.name)?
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
        system_props.wait(index, serial)?;
        Ok(())
    }
}
