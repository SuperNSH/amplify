pub fn aws_domain(region: &str) -> &'static str {
    if region.starts_with("cn-") {
        "amazonaws.com.cn"
    } else {
        "amazonaws.com"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn china_regions_use_their_own_domain() {
        assert_eq!(aws_domain("cn-north-1"), "amazonaws.com.cn");
        assert_eq!(aws_domain("cn-northwest-1"), "amazonaws.com.cn");
        assert_eq!(aws_domain("eu-west-1"), "amazonaws.com");
    }
}
