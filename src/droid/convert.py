"""
Module to convert the Sigma rules
"""
import sys
import yaml

from pathlib import Path
from typing import Optional
from rich import print
from sigma.plugins import InstalledSigmaPlugins
from sigma.conversion.base import Backend, SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaTransformationError
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.exceptions import SigmaConversionError
from droid.search import search_rule
from droid.export import export_rule
from droid.integrity import integrity_rule
from droid.platforms.elastic import ElasticPlatform, eql_backend, esql_backend
from droid.platforms.registry import get_platform
from droid.color import ColorLogger
from droid.rule_loader import load_rule_content
from droid.variants import (
    Variant,
    VariantConfigError,
    resolve_variants,
    select_variants,
    variant_rule_content,
)

# A pipeline declares that a rule cannot be expressed for its telemetry by
# starting a failure message (`rule_failure`, `detection_item_failure`) with
# this marker: droid then warns instead of failing the run.
RULE_NOT_COMPATIBLE_MARKER = "Rule not compatible"


def is_rule_not_compatible(exc: Exception) -> bool:
    """Whether a conversion failure is a known limitation of the telemetry

    Only a `SigmaTransformationError` whose message starts with the marker
    qualifies; every other failure keeps being an error.
    """

    return isinstance(exc, SigmaTransformationError) and str(exc).startswith(RULE_NOT_COMPATIBLE_MARKER)


def _rule_not_compatible_message(rule_file, rule_content, exc) -> str:
    variant = (rule_content or {}).get("_droid_variant")
    variant_label = f" [{variant['name']}]" if variant else ""
    return f"{RULE_NOT_COMPATIBLE_MARKER}: {rule_file}{variant_label} - {exc}"


class Conversion:
    """Base class handling the conversion

    Args:
        parameters(dict)
    """
    def __init__(self, parameters: dict, base_config, platform_name, logger_param) -> None:
        self.logger = ColorLogger(__name__, **logger_param)
        self._parameters = parameters["pipelines"]
        self._platform_variants = parameters.get("variants")
        self._filters_directory = base_config.get("sigma_filters_directory", None)
        self._platform_name = platform_name
        self._logger_param = logger_param

    def select_rule_variants(self, rule_content, variant_allowlist=None) -> list[Variant]:
        """Resolve the telemetry variants serving a rule's log source

        A log source can be served by more than one pipeline group — Sysmon and
        a third-party EDR for windows/process_creation — and each produces its
        own query deployed as its own object.

        Args:
            rule_content: The parsed rule content dictionary
            variant_allowlist: Optional list of variant names a target carries,
                               falling back to the platform-wide allowlist

        Return: a list of Variant, primary first, empty when the rule is unsupported
        """

        variants = resolve_variants(rule_content, self._parameters)

        if not variants:
            return []

        allowlist = variant_allowlist if variant_allowlist is not None else self._platform_variants
        selected = select_variants(variants, allowlist)

        for variant in selected:
            self.logger.info(f"Pipeline config found: {variant.group}")

        return selected

    def get_pipeline_config_group(self, rule_content):
        """Retrieve the logsource config group name of the primary variant

        Return: a str with the pipeline config group, or None when unsupported
        """

        variants = resolve_variants(rule_content, self._parameters)

        return variants[0].group if variants else None

    def ms_cloud_kusto(self) -> str | None:
        """Function to select the right Kusto backend

        Return:
            "kusto" if one of the mscloud platforms or None
        """
        return "kusto" if self._platform_name in ["microsoft_sentinel", "microsoft_xdr"] else None

    def init_sigma_filters(self, rule_file, customer_filter_directory: Optional[str] = None) -> None:
        """Function to load Sigma filters
        
        Loads filters from both the default filters directory AND customer-specific directory.
        This allows base filters to be applied to all rules while customer-specific filters
        can add or override for specific customers.
        
        Args:
            rule_file: Path to the sigma rule file
            customer_filter_directory: Optional additional filter directory for customer-specific filters
        
        Returns:
            SigmaCollection with rule and all applicable filters loaded
        """
        paths_to_load = []
        
        # Always load default filters first (if configured)
        if self._filters_directory:
            default_filter_path = Path(self._filters_directory)
            if default_filter_path.exists():
                paths_to_load.append(default_filter_path)
                self.logger.debug(f"Loading default filters from: {self._filters_directory}")
        
        # Then load customer-specific filters (if provided)
        if customer_filter_directory:
            customer_filter_path = Path(customer_filter_directory)
            if customer_filter_path.exists():
                paths_to_load.append(customer_filter_path)
                self.logger.debug(f"Loading customer-specific filters from: {customer_filter_directory}")
            else:
                self.logger.warning(f"Customer filter directory does not exist: {customer_filter_directory}")
        
        # Always include the rule file
        paths_to_load.append(Path(rule_file))
        
        filters = SigmaCollection.load_ruleset(paths_to_load)

        return filters

    def init_sigma_rule(self, rule_file, customer_filter_directory: Optional[str] = None) -> None:
        """Function to load a sigma rule

        Args:
            rule_file: Path to the sigma rule file
            customer_filter_directory: Optional customer-specific filter directory for MSSP mode
                                       (will be combined with default filters, not replace them)
        """
        with open(rule_file, "r", encoding="utf-8") as file:
            # Load with filters if any filter directory is configured
            if self._filters_directory or customer_filter_directory:
                if customer_filter_directory:
                    self.logger.debug(f"Loading rule with default + customer-specific filters from: {customer_filter_directory}")
                else:
                    self.logger.debug("Loading rule with default filters only")
                sigma_rule = self.init_sigma_filters(rule_file, customer_filter_directory)
            else:
                sigma_rule = SigmaCollection.from_yaml(file)

        return sigma_rule

    @staticmethod
    def _file_has_correlation(rule_file) -> bool:
        """Return True if any YAML document in the rule file is a correlation rule.

        Correlation files typically contain the referenced atomic rules followed by the
        `correlation:` document, so we must scan all documents — not just the first one
        returned by `load_rule`.
        """
        with open(rule_file, "r", encoding="utf-8") as stream:
            for doc in yaml.safe_load_all(stream):
                if isinstance(doc, dict) and "correlation" in doc:
                    return True
        return False

    @staticmethod
    def _eql_correlation_incompatibility(rule_content):
        """Tell why EQL cannot express a correlation as the rule means it

        Only event_count with gte (a sequence `with runs=N`, at least N events)
        and temporal (a sample) come out as the rule means them. The backend
        renders any other event_count condition as at least N events too,
        value_count as a sequence joined on the counted field, which matches N
        events sharing one value instead of N distinct ones, and
        temporal_ordered as a query Elasticsearch cannot parse.

        Return: the reason as a str, or None when EQL renders it faithfully
        """

        correlation = rule_content.get("correlation") or {}
        correlation_type = correlation.get("type")
        if correlation_type == "temporal":
            return None
        if correlation_type == "event_count":
            if set((correlation.get("condition") or {}).keys()) == {"gte"}:
                return None
            return "EQL only counts at least a number of events, the condition must be gte"
        if correlation_type == "value_count":
            return "EQL matches events sharing the counted value instead of distinct values"
        return f"EQL cannot express a {correlation_type} correlation"

    @staticmethod
    def _converted_rule(sigma_collection, rule_converted):
        """Return the rule of the collection the query was converted from"""

        for rule in sigma_collection.rules:
            try:
                if rule_converted in rule.get_conversion_result():
                    return rule
            except SigmaConversionError:
                continue
        return None

    @staticmethod
    def _rule_has_regex_modifier(rule_content) -> bool:
        """Check if a Sigma rule uses the |re (regex) modifier in its detection section.

        Args:
            rule_content: The parsed rule content dictionary

        Returns:
            True if any detection field uses the |re modifier
        """
        detection = rule_content.get("detection", {})
        if not isinstance(detection, dict):
            return False
        for key, value in detection.items():
            if key == "condition":
                continue
            if isinstance(value, dict):
                if any("|re" in field_key for field_key in value):
                    return True
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, dict):
                        if any("|re" in field_key for field_key in item):
                            return True
        return False

    def convert_rule(self, rule_content, rule_file, platform, customer_filter_directory: Optional[str] = None):
        """Convert a Sigma rule to the target platform query language

        When `rule_content` already carries a variant — i.e. it came out of
        `variant_rule_content` — it is converted with that variant's pipeline
        group. Otherwise the primary variant of its log source is used, which is
        the only variant a config predating this feature ever has.

        Args:
            rule_content: The parsed rule content dictionary
            rule_file: Path to the rule file
            platform: The target platform instance
            customer_filter_directory: Optional customer-specific filter directory for MSSP mode
        """
        declared_variant = rule_content.get("_droid_variant")

        if declared_variant:
            pipeline_params = declared_variant["config"]
        else:
            variants = resolve_variants(rule_content, self._parameters)
            if not variants:
                self.logger.warning(f"Rule not supported: {rule_file}", extra={"rule_file": rule_file, "rule_content": rule_content})
                return None
            self.logger.info(f"Pipeline config found: {variants[0].group}")
            pipeline_params = variants[0].config

        return self._convert_for_group(
            rule_content, rule_file, platform, pipeline_params, customer_filter_directory
        )

    def _convert_for_group(self, rule_content, rule_file, platform, pipeline_params,
                           customer_filter_directory: Optional[str] = None):
        """Convert a Sigma rule using one pipeline config group

        Return: a str with the converted query, or None when the rule cannot be
        converted for this group
        """
        plugins = InstalledSigmaPlugins.autodiscover()
        backends = plugins.backends
        pipeline_resolver = plugins.get_pipeline_resolver()

        backend_name = self.ms_cloud_kusto() or self._platform_name
        if backend_name not in backends:
            self.logger.error(f"{backend_name} backend not installed.")
            exit(1)

        # Pipeline config

        # Correlation rules can override both the pipelines list (`pipelines_correlation`)
        # and the output format (`format_correlation`) to fall back to a
        # non-data-model pipeline + default format because data_model finalizers don't
        # work on correlation rules.
        is_correlation_rule = "correlation" in rule_content or self._file_has_correlation(rule_file)
        if is_correlation_rule and "pipelines_correlation" in pipeline_params:
            pipeline_config = pipeline_params["pipelines_correlation"]
        else:
            pipeline_config = pipeline_params["pipelines"]
        if is_correlation_rule and "format_correlation" in pipeline_params:
            self._format = pipeline_params["format_correlation"]
        elif "format" in pipeline_params:
            self._format = pipeline_params["format"]
        else:
            self._format = "default"

        # Check for incompatible combination: Splunk datamodel format with regex modifiers
        if (self._platform_name == "splunk"
                and self._format == "data_model"
                and self._rule_has_regex_modifier(rule_content)):
            self.logger.warning(
                f"Rule not compatible: {rule_file} - "
                "Splunk datamodel format does not support the |re (regex) modifier. "
                "Use a different output format or remove the regex modifier from the rule.",
                # https://github.com/SigmaHQ/pySigma-backend-splunk/issues/60
                extra={"rule_file": rule_file, "rule_content": rule_content}
            )
            return None

        # The EQL backend turns some correlations into queries that do not
        # mean what the rule says
        if self._platform_name == "eql" and is_correlation_rule:
            incompatibility = self._eql_correlation_incompatibility(rule_content)
            if incompatibility:
                self.logger.warning(
                    f"Rule not compatible: {rule_file} - {incompatibility}, use esql",
                    extra={"rule_file": rule_file, "rule_content": rule_content}
                )
                return None

        backend_class = backends[self.ms_cloud_kusto() or self._platform_name]
        if self._platform_name == "esql":
            backend_class = esql_backend(backend_class)
        elif self._platform_name == "eql":
            backend_class = eql_backend(backend_class)
        if pipeline_config:
            pipeline = pipeline_resolver.resolve(pipeline_config)
        else:
            pipeline = None
        backend: Backend = backend_class(processing_pipeline=pipeline)

        # Log filter application details
        if customer_filter_directory and self._filters_directory:
            self.logger.info(f"Applying default filters + customer-specific filters from {customer_filter_directory}")
        elif customer_filter_directory:
            self.logger.info(f"Applying customer-specific filters from {customer_filter_directory}")
        elif self._filters_directory:
            self.logger.debug(f"Applying default filters from {self._filters_directory}")

        sigma_rule = self.init_sigma_rule(rule_file, customer_filter_directory)
        queries = backend.convert(sigma_rule, self._format)
        rule_converted = queries[0]
        if is_correlation_rule:
            # The backend emits every rule the correlation does not reference
            # ahead of it: deploy the correlation's own query
            correlation = next(
                (rule for rule in sigma_rule.rules if isinstance(rule, SigmaCorrelationRule)), None
            )
            if correlation is not None and correlation.get_conversion_result():
                rule_converted = correlation.get_conversion_result()[0]
        # For esql and eql backend only
        if isinstance(platform, ElasticPlatform):
            platform.get_index_name(self._converted_rule(sigma_rule, rule_converted))
        self.logger.info(f"Successfully convert the rule {rule_file}", extra={"rule_file": rule_file, "rule_content": rule_content, "rule_format": self._format, "rule_converted": rule_converted})
        return rule_converted

def load_rule(rule_file):

    try:
        object = load_rule_content(rule_file)
        if isinstance(object, dict) and "fields" in object:
            object.pop("fields")
            # Here we remove the fields to avoid Sigma to arbitrary
            # convert the rule to {{ query }} | table field1,field2
            # https://github.com/SigmaHQ/pySigma-backend-splunk/issues/27
        return object
    except yaml.YAMLError as exc:
        print(exc)
        print("Error reading {0}".format(rule_file))
        return True

def convert_sigma_rule(rule_file, parameters, logger, sigma_objects, target, platform, error, search_warning, rules, logger_param):

    logger.debug("processing rule {0}".format(rule_file))

    rule_content = load_rule(rule_file)
    sigma_objects[rule_content["title"]] = rule_content
    error, search_warning = convert_sigma(parameters, logger, rule_content, rule_file, target, platform, error, search_warning, rules, logger_param)
    return error, search_warning

def _render_mssp_conversions(rule_file, rule_content, target, platform, export_list_mssp, logger):
    """Render the DEFAULT conversion and every customer's, one query per variant

    A log source can be served by several telemetry sources, and a customer only
    carries some of them. What a customer actually gets deployed is therefore the
    intersection of the rule's variants and their own `variants` allowlist —
    rendering the whole fan-out would advertise queries that will never reach
    their workspace.

    Return: True when a conversion failed, False otherwise
    """

    logger.info(f"Converting rule: {rule_file}")

    try:
        variants = target.select_rule_variants(rule_content)
    except VariantConfigError as e:
        logger.error(f"Invalid variant configuration for {rule_file} - error: {e}",
                     extra={"rule_file": rule_file, "rule_content": rule_content, "error": e})
        return True

    if not variants:
        logger.warning(f"Rule not supported: {rule_file}",
                       extra={"rule_file": rule_file, "rule_content": rule_content})
        return False

    error = False

    for variant in variants:
        content = variant_rule_content(rule_content, variant)
        try:
            converted = target.convert_rule(content, rule_file, platform)
        except Exception as e:
            if is_rule_not_compatible(e):
                logger.warning(f"  [DEFAULT{_variant_label(variant, variants)}] {_rule_not_compatible_message(rule_file, content, e)}",
                               extra={"rule_file": rule_file, "error": e, "rule_content": content})
                continue
            logger.error(f"  [DEFAULT{_variant_label(variant, variants)}] Conversion failed: {e}")
            error = True
            continue

        # convert_rule returns None when the rule is unsupported; the warning is
        # already emitted inside convert_rule, so there is nothing left to render.
        if converted is None:
            continue

        logger.info(f"  [DEFAULT{_variant_label(variant, variants)}]")
        sys.stdout.write(converted + "\n")

    for group, info in export_list_mssp.items():
        customer_name = info.get('customer_name', group)
        customer_filter_dir = info.get('customer_filters_directory')

        try:
            customer_variants = target.select_rule_variants(rule_content, info.get('variants'))
        except VariantConfigError as e:
            logger.warning(f"  [{customer_name}] Invalid variant configuration: {e}")
            error = True
            continue

        # Without filters *and* with the same telemetry as the default, the
        # customer's queries are character for character the default ones.
        if not customer_filter_dir and customer_variants == variants:
            logger.info(f"  [{customer_name}] No filters configured - same as default")
            continue

        for variant in customer_variants:
            content = variant_rule_content(rule_content, variant)
            try:
                converted = target.convert_rule(content, rule_file, platform, customer_filter_dir)
            except Exception as e:
                if is_rule_not_compatible(e):
                    logger.warning(f"  [{customer_name}{_variant_label(variant, variants)}] {_rule_not_compatible_message(rule_file, content, e)}",
                                   extra={"rule_file": rule_file, "error": e, "rule_content": content})
                    continue
                logger.warning(f"  [{customer_name}{_variant_label(variant, variants)}] Conversion failed: {e}")
                error = True
                continue

            if converted is None:
                continue

            logger.info(f"  [{customer_name}{_variant_label(variant, variants)}]")
            sys.stdout.write(converted + "\n")

    return error

def _variant_label(variant, variants):
    """Name the variant only once there is more than one to tell apart

    A log source served by a single telemetry source keeps the bare label it has
    always been rendered under.
    """

    return "" if len(variants) == 1 else f" / {variant.name}"

def convert_rules(parameters, droid_config, base_config, logger_param):

    logger = ColorLogger(__name__, **logger_param)

    error = False
    search_warning = False

    sigma_objects = {}

    path = Path(parameters.rules)

    rules = []

    if parameters.platform and parameters.convert:
        platform_name = parameters.platform
        target = Conversion(droid_config, base_config, platform_name, logger_param)
        platform = None
        
        # Handle MSSP convert mode - show conversions for each customer with their filters
        if parameters.mssp:
            export_list_mssp = droid_config.get("export_list_mssp", None)
            if not export_list_mssp:
                logger.error(f"No export_list_mssp found in configuration for platform {platform_name}")
                error = True
                return error, search_warning
            
            logger.info("MSSP Convert Mode: Converting rules for each customer with their filters")
            
            # Process rules for each customer
            if path.is_dir():
                for rule_file in path.rglob("*.y*ml"):
                    if _render_mssp_conversions(rule_file, load_rule(rule_file), target, platform, export_list_mssp, logger):
                        error = True
                    print()  # Empty line between rules for readability

            elif path.is_file():
                error = _render_mssp_conversions(path, load_rule(path), target, platform, export_list_mssp, logger)

            return error, search_warning

    if parameters.platform and (parameters.search or parameters.export or parameters.integrity):
        platform_name = parameters.platform
        target = Conversion(droid_config, base_config, platform_name, logger_param)
        platform = get_platform(parameters, droid_config, logger_param, raw=False)
        if parameters.mssp and hasattr(platform, "set_convert_rule_callback"):
            platform.set_convert_rule_callback(
                lambda rule_content, rule_file, plat, customer_filter_dir: target.convert_rule(
                    rule_content, rule_file, plat, customer_filter_dir
                )
            )

    if path.is_dir():
        error_i = False
        search_warning_i = False
        for rule_file in path.rglob("*.y*ml"):
            error, search_warning = convert_sigma_rule(rule_file, parameters, logger, sigma_objects, target, platform, error, search_warning, rules, logger_param)
            if parameters.module:
                rules.append(error)
            if error:
                error_i = True
            if search_warning:
                search_warning_i = True
        if error_i:
            error = True
            return error, search_warning
        if search_warning_i:
            search_warning = True
            return error, search_warning

    elif path.is_file():
        error, search_warning = convert_sigma_rule(path, parameters, logger, sigma_objects, target, platform, error, search_warning, rules, logger_param)
        if parameters.module:
            rules.append(error)
    else:
        print(f"The path {path} is neither a directory nor a file.")

    if parameters.search:
        return error, search_warning

    elif parameters.module:
        # Remove None values
        rules_list = []
        for val in rules:
            if val != None :
                rules_list.append(val)
        return rules_list

    elif parameters.export:
        return error
    elif parameters.integrity:
        return error
    else:
        return error, search_warning


def convert_sigma(
        parameters, logger, rule_content,
        rule_file, target, platform,
        error, search_warning, rules,
        logger_param):
    """Convert and dispatch a rule, once per telemetry variant of its log source

    Each variant is converted, searched, exported and checked independently, so
    a pipeline that breaks for one telemetry source never costs the others.
    """

    try:
        variants = target.select_rule_variants(rule_content)
    except VariantConfigError as e:
        logger.error(f"Invalid variant configuration for {rule_file} - error: {e}", extra={"rule_file": rule_file, "error": e, "rule_content": rule_content})
        return True, search_warning

    if not variants:
        logger.warning(f"Rule not supported: {rule_file}", extra={"rule_file": rule_file, "rule_content": rule_content})
        return error, search_warning

    for variant in variants:
        error, search_warning = convert_sigma_variant(
            parameters, logger, variant_rule_content(rule_content, variant),
            rule_file, target, platform,
            error, search_warning, rules,
            logger_param)

    return error, search_warning


def convert_sigma_variant(
        parameters, logger, rule_content,
        rule_file, target, platform,
        error, search_warning, rules,
        logger_param):
    """Convert and dispatch one telemetry variant of a rule

    `rule_content` is the variant's own content: its `id` and `title` already
    carry the identity this variant deploys under.
    """

    try:
        rule_converted = target.convert_rule(rule_content, rule_file, platform)

        logger.debug(f"Rule {rule_file} converted into:", extra={"rule_file": rule_file, "rule_converted": rule_converted, "rule_content": rule_content})
        if not (parameters.export or parameters.search or parameters.integrity or parameters.module) and rule_converted:
            sys.stdout.write(rule_converted + "\n")

    except SigmaFeatureNotSupportedByBackendError as e:
        logger.warning(f"Sigma Backend Error: {rule_file} - error: {e}", extra={"rule_file": rule_file, "error": e, "rule_content": rule_content})
        error = False
        return error, search_warning

    except SigmaTransformationError as e:
        if is_rule_not_compatible(e):
            # A known limitation of this telemetry source, not a broken
            # pipeline. `error` is left as it is: it carries the outcome of the
            # rule's other variants, which this one must not clear.
            logger.warning(_rule_not_compatible_message(rule_file, rule_content, e), extra={"rule_file": rule_file, "error": e, "rule_content": rule_content})
            return error, search_warning
        if "not supported by backend" in str(e):
            logger.warning(f"Backend does not support this correlation type: {rule_file}", extra={"rule_file": rule_file, "error": e, "rule_content": rule_content})
            error = False
            return error, search_warning
        logger.error(f"Sigma Transformation error: {rule_file} - error: {e}", extra={"rule_file": rule_file, "error": e, "rule_content": rule_content})
        error = True
        return error, search_warning
    except SigmaConversionError as e:
        if "not supported by backend" in str(e):
            logger.warning(f"Backend does not support this correlation type: {rule_file}", extra={"rule_file": rule_file, "error": e, "rule_content": rule_content})
            error = False
            return error, search_warning
        logger.error(f"Sigma Conversion error: {rule_file} - error: {e}", extra={"rule_file": rule_file, "error": e, "rule_content": rule_content})
        error = True
        return error, search_warning
    except NotImplementedError as e:
        if "not supported by backend" in str(e):
            logger.warning(f"Backend does not support this correlation type: {rule_file}", extra={"rule_file": rule_file, "error": e, "rule_content": rule_content})
            error = False
            return error, search_warning
        logger.error(f"Sigma Transformation error: {rule_file} - error: {e}", extra={"rule_file": rule_file, "error": e, "rule_content": rule_content})
        error = True
        return error, search_warning
    except Exception as e:
            logger.error(f"Fatal error when compiling the rule {rule_file} - verify the backend {e} is installed")
            error = True
            pass

    if parameters.export and parameters.search and rule_converted:
        try:
            error, search_warning = search_rule(parameters, rule_content, rule_converted, platform, rule_file, error, search_warning, logger_param)
        except Exception as e:
            logger.error(f"Could not export the rule {rule_file} since the search ran into error.", extra={"rule_file": rule_file, "error": e, "rule_content": rule_content})
            error = True

        if not error:
            error = False
            error = export_rule(parameters, rule_content, rule_converted, platform, rule_file, error, logger_param)

        return error, search_warning

    elif parameters.search and rule_converted:
        error, search_warning = search_rule(parameters, rule_content, rule_converted, platform, rule_file, error, search_warning, logger_param)
        return error, search_warning

    elif parameters.export and rule_converted:
        error = export_rule(parameters, rule_content, rule_converted, platform, rule_file, error, logger_param)
        return error, search_warning

    elif parameters.integrity and rule_converted:
        error = integrity_rule(parameters, rule_converted, rule_content, platform, rule_file, error, logger_param)
        return error, search_warning

    elif parameters.module:
        rules.append(rule_converted)
        return error, search_warning

    else:
        return error, search_warning